# AuxOS Release 2 — Generated Rune View Model (`ui/generated`)

`#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]` deterministic software model for
task **VIEWS**: parses bounded generated view trees, validates layout/accessibility/actions,
binds only declared actions, preserves user edits across model refresh, denies protected
approvals, and provides a built-in editable fallback. It uses the Rust core/alloc subset only
(no external crates).

## Source format

Generated views use a bounded line-oriented Rune view tree format (`rune-view-v1`):

```
view width=640 height=400 model=1 {
  action refresh name="Refresh model"
  action toggle name="Toggle done"
  group key=root bounds=0,0,640,320 name="Workspace" {
    text key=title bounds=20,20,300,24 text="Tasks"
    button key=refresh bounds=16,60,120,32 name="Refresh" action=refresh
    input key=note bounds=16,104,300,40 name="Release note" value="Draft" editable=true
    checkbox key=done bounds=16,156,200,32 name="Mark done" action=toggle
    text key=status bounds=16,200,300,24 text="Ready"
  }
}
```

- `view` requires `width=640 height=400 model=<u64>` and one `{ ... }` block; the viewport must
  match `640x400`.
- `action <id> name="<display name>"` declarations appear before the single root node. Action
  ids and node keys are lowercase ASCII identifiers (`a-z0-9_-`, <=32 bytes).
- Roles: `group` (may have children), `text`, `button`, `input`, `checkbox`.
- Node attributes: required `key`, `bounds=x,y,w,h`; optional `name` (accessible name), `text`,
  `value`, `action`, `editable=true|false`, `disabled=true|false`. String values may be quoted
  with `\"` and `\\` escapes; `#` starts a comment; lines are bounded and fully parsed;
  unknown/duplicate/missing attributes fail closed. Role-inappropriate attributes fail closed
  when set to non-empty/true values: `group` cannot set `text`, `value`, `editable`, or
  `disabled`; `text` requires `text` and cannot set `value`, `editable`, or `disabled`;
  `button` and `checkbox` require `name` and `action` and cannot set `text`, `value`, or
  `editable`; `input` requires `name` and cannot set `text`. Explicit empty/false values
  normalize to the absent default on bounded nodes.
- Limits: source <=8192 bytes, <=64 nodes, depth <=8, <=16 actions, <=16 tokens/line, <=192-byte
  tokens, accessible names <=96 bytes, visible text and edit values <=128 bytes, <=32 preserved
  edit entries.

## API

- `parse_view(&str) -> Result<ViewTree, ViewError>` performs bounded tokenization and builds the
  tree (`model`, viewport, declarations, `root`).
- `validate_view(ViewTree) -> Result<ValidatedView, ViewError>` enforces layout, accessibility,
  unique keys, action identity/declarations, and protected-action/region rules.
  `compile_view(&str)` is parse + validate.
- `ValidatedView::{model, viewport, actions, root, node, focus_order, accessibility}` exposes
  validated metadata; `accessibility(focused)` returns preorder `AccessibilityEntry` values with
  role, accessible name, input value, focusability, focused/disabled state, and bounds.
- `GeneratedUi::{new, from_source_or_fallback, fallback, is_fallback, view, focused_key}` owns
  the current validated view, focus, renderer-independent edit overlay, and fallback state.
- `GeneratedUi::{edit, focus_next, focus_previous, focus_key, activate_focused, activate_key,
  activate_action, refresh, enter_fallback}` drive the headless runtime.
- `ScriptStep`/`run_script` execute deterministic headless scripts returning `UiEvent`
  (`FocusMoved`, `Edited`, `Activated`, `Refreshed`, `EnteredFallback`) or `UiError`
  (`View`, `UnknownNode`, `NotFocusable`, `Disabled`, `NotEditable`, `NoAction`,
  `NoFocusedNode`, `ProtectedApprovalDenied`, `UndeclaredAction`, `ActionNotBound`,
  `EditLimitReached`, `TextTooLong`, `InvalidText`).

## Invariants

- **Bounds and layout**: root must be a `group`; every bounds rectangle must have positive width
  and height, lie fully inside the `640x400` viewport, and not overlap the system-owned protected
  approval region `[0,320,640,80]`. Children must lie inside their parent, and direct siblings
  must not overlap. Keys are globally unique and may not use the reserved `protected-*`
  namespace.
- **Actions**: buttons and checkboxes require a declared action; inputs may optionally bind one;
  actions are rejected on non-interactive nodes. Every bound action must be declared, declared
  ids are unique and non-protected, and activation emits exact identity
  `{ action_id, node_key, model, provenance }`. Undeclared ids fail validation and activation.
  `approve_release` is reserved: it cannot be declared or bound, and `activate_action` rejects it
  with `ProtectedApprovalDenied` for both hardware-trusted and synthetic provenance. Generated
  views never bind or invoke the compositor-owned protected approval control.
- **Accessibility**: text nodes require text (used as accessible name when `name` is absent);
  buttons, inputs, and checkboxes require non-empty accessible names; all text/names/values are
  length-bounded and control-character-free. Focusability is role-based interactive and not
  disabled.
- **Focus**: focus order is deterministic preorder over enabled interactive nodes, initially the
  first; next/previous wrap; a refresh keeps the focused key when it remains focusable, otherwise
  repairs focus to the first focusable node.
- **Edits and refresh**: only enabled editable input nodes accept bounded, control-free edits.
  Edits are stored in a keyed overlay. `refresh` compiles and validates the new source before
  touching state; invalid refresh returns an error and leaves the current view, focus, and edits
  unchanged. Valid refresh updates the model and generated defaults, reapplies matching edits,
  retains unmatched edit entries up to the bound, and reports `applied_edits`/`kept_edits`.
- **Fallback**: `fallback()` / `from_source_or_fallback()` provide a built-in tree
  (`fallback-root`, `fallback-title`, editable `fallback-editor` input with accessible names).
  `enter_fallback()` switches to it while keeping edit entries; a later valid `refresh` exits
  fallback and preserves edits applicable to the generated tree.

## Scope and limits

This crate is a deterministic headless model of the untrusted generated-view boundary, not a
Rune interpreter, font/layout engine, rasterizer, or physical input stack. It assumes the fixed
AuxOS viewport `640x400` and protected approval band `[0,320,640,80]`; real display/input and
hardware-attested approval stay in the compositor/input TCB. Scripted `InputProvenance` is an
explicit model input, not a hardware trust claim. The bounded markup parser stands in for
serialized generated Rune trees so the validation/binding/edit/fallback policy can be verified
offline without the external Rune dependency.

## Verification

`ui/generated` is self-contained under a workspace with the shared strict lints. When registered
as a workspace member (the isolated task commit intentionally leaves root workspace files
untouched), run:

```sh
cargo +stable fmt -p auxos-generated-ui --check
cargo +stable clippy -p auxos-generated-ui --all-targets --offline --locked -- -D warnings
cargo +stable test -p auxos-generated-ui --offline --locked -- --nocapture
```

The contract test suite covers the parser/validator, layout/accessibility/action negatives,
node/action/depth/source bounds, focus wrapping/skipping/repair, edit-preserving refresh, failure
atomicity, protected approval denial, and the built-in editable fallback, and prints:

```
VIEWS_DRILL status=pass action_identity=1 actions_declared_only=1 accessibility=1 invalid_layouts=1 node_bounds=1 action_bounds=1 parser=1 model_refresh=1 edits_preserved=1 focus_order=1 protected_approval=denied fallback_editor=1
```

## Temporary Scaffolding / Removal Plan

The text tree format, `ScriptStep` headless runner, and built-in fallback tree are deterministic
scaffolding for Release 2 verification. When the agents/host runtime emits real Rune element
trees, replace `parse_view` with the bounded upstream tree decoding/adapter while keeping the
`validate_view` invariants (node/depth/text limits, layout containment/disjointness, protected
region denial, accessible-name rules, declared action binding) and the `ValidatedView` boundary.
Keep the keyed edit overlay, focus repair, atomic refresh, and editable fallback semantics, but
back them with real surface/IME edit state, and route `Activate*` through the compositor/input
service with hardware provenance while keeping `approve_release` exclusively in the protected
compositor surface. Retain the scripted negative/positive tests as regression coverage and
delete only the temporary markup parser and scripted driver once equivalent host fixtures exist.
