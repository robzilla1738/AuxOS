# ADR-0031: Generated Rune View Model — Validation, Declared Actions, Edit Preservation, and Editable Fallback

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `VIEWS` (Release 2)
- **Owners**: UI Surfaces & Agent Presentation

## Problem

VIEWS requires agent-generated Rune views to be bounded, validated, accessible, and
untrusted: generated views may bind and activate only declared actions, must never bind
protected approval controls, must preserve user edits across model refreshes, repair focus
deterministically, and fall back to a built-in editable view when generation is invalid or
unavailable. The crate must verify this policy headlessly without depending on the Rune
runtime, fonts, rasterizer, or physical input stack.

## Decision

1. **Bounded generated view format and validation (`ui/generated`)**:
   - A line-oriented `rune-view-v1` source format declares up to 16 actions and one
     `640x400` view tree (`group`/`text`/`button`/`input`/`checkbox` roles), with strict
     source, node, depth, token, text, and edit bounds. Parsing rejects unknown, duplicate,
     or missing attributes and malformed tokens.
   - `validate_view` enforces unique keys, valid bounds fully inside the viewport, no
     overlap with the system protected approval band `[0,320,640,80]`, parent containment,
     sibling disjointness, role-specific accessibility names/text, and focusability rules.
     Keys may not use the reserved `protected-*` namespace.
   - `ValidatedView` exposes model, viewport, declared actions, root, focus order, and
     accessibility entries with role, accessible name, value, focusability, disabled/focused
     state, and bounds.
2. **Declared action binding and protected approval denial**:
   - Buttons and checkboxes require a declared action; inputs may bind one; actions are
     rejected on non-interactive roles, undeclared ids fail validation, and activation emits
     the exact identity `{ action_id, node_key, model, provenance }`.
   - `approve_release` is reserved: it cannot be declared or bound, and activation rejects it
     with `ProtectedApprovalDenied` for both synthetic and hardware-trusted provenance.
     Generated views never bind or invoke the compositor-owned protected approval control.
3. **Edits, focus, refresh, and fallback**:
   - Edits apply only to enabled editable inputs and are stored in a keyed overlay with
     length/control-character validation. `refresh` compiles and validates the new source
     atomically before mutation; invalid refresh leaves view, focus, and edits unchanged.
     Valid refresh updates the model/defaults, reapplies matching edits, preserves unmatched
     entries up to bounds, and repairs focus by key or falls back to the first focusable node.
   - Built-in `fallback()` exposes a deterministic editable tree (`fallback-root`,
     `fallback-title`, editable `fallback-editor`). `enter_fallback` preserves edit entries,
     and a subsequent valid refresh exits fallback while retaining applicable edits.
4. **Headless software scope**:
   - The bounded markup parser and headless `ScriptStep` runner are deterministic
     scaffolding standing in for serialized Rune trees/input; this is not a Rune interpreter,
     font/layout/raster engine, physical input stack, or hardware provenance. Scripted
     `InputProvenance` is model input only; display/input and hardware-attested approval
     remain in the compositor TCB.

## Rejected Alternatives

- **Trusting generated trees/layout or allowing arbitrary action ids**: Rejected; all
  parsing, layout containment/disjointness, accessibility, and declared-action checks fail
  closed.
- **Letting generated views render or approve protected dialogs**: Rejected; protected
  region overlap is rejected, `approve_release` is reserved, and activation always denies
  it regardless of provenance.
- **Mutating the current view before validating a refresh**: Rejected; refresh validates
  first and is atomic on errors; edits survive valid refresh/fallback transitions.
- **Failing closed to a blank screen without recovery**: Rejected; a built-in editable
  fallback keeps core editing usable and preserves edits for later refresh.
- **Skipping resize/depth/key bounds**: Rejected; parser and validator enforce fixed bounds
  and capacity limits.

## Invariant

- Every rectangle has positive dimensions, fits inside the viewport, avoids the protected
  approval band, and satisfies parent containment and sibling non-overlap; keys are globally
  unique and outside `protected-*`.
- Interactive nodes satisfy accessibility requirements; all bound actions are declared and
  non-protected; activation emits exact action/node/model/provenance identity.
- Focus order is deterministic preorder over enabled interactive nodes; refresh is atomic
  and preserves matching edits; fallback provides an editable tree and preserves edits.

## Verification Method

- `cargo +stable fmt -p auxos-generated-ui --check`,
  `cargo +stable clippy -p auxos-generated-ui --all-targets --offline --locked -- -D warnings`,
  and `cargo +stable test -p auxos-generated-ui --offline --locked -- --nocapture`
  exercise parser/validator, layout/accessibility/action negatives, bounds, focus repair,
  edit-preserving refresh, failure atomicity, protected-denial, and fallback tests printing
  `VIEWS_DRILL status=pass action_identity=1 actions_declared_only=1 accessibility=1 invalid_layouts=1 node_bounds=1 action_bounds=1 parser=1 model_refresh=1 edits_preserved=1 focus_order=1 protected_approval=denied fallback_editor=1`.
- `./build/verify.py verify-views --out-dir target/verify-out/VIEWS` runs the pin-gated
  VIEWS verification suite (integration wiring in the root verifier).

## Migration Trigger

When the agents/host runtime emits real Rune element trees and the consumer stack supports
real input/IME: replace `parse_view` with a bounded decoder/adapter for upstream trees
while retaining `validate_view` invariants and the `ValidatedView` boundary; back the edit
overlay, focus repair, atomic refresh, and editable fallback with real surface/IME state;
route activations through compositor/input service with hardware provenance while keeping
`approve_release` exclusively in the protected compositor surface. Delete the temporary
markup parser/scripted driver once equivalent host fixtures exist; retain negative and
positive tests as regression coverage.
