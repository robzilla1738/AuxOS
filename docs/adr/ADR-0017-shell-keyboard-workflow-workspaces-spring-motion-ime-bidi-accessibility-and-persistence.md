# ADR-0017: Keyboard-First Shell with Workspaces, Motion Modes, IME/Bidi/Accessibility, and STORE Persistence

- **Status**: Accepted
- **Date**: 2026-12-17
- **Task**: `SHELL` (Release 1)
- **Owners**: Desktop Shell

## Problem

SHELL requires workspaces, launcher, window management, spring motion, notifications, file
view, search, editor, terminal and task inspector; a complete desktop workflow driven purely
by keyboard; IME composition, scaling, bidirectional text, screen-reader navigation, reduced
motion; and persistent edits after restart.

## Decision

1. **Desktop state model (`ui/shell/src/lib.rs`)**:
   - `ShellState` holds two workspaces (independent files, active file, editor content/cursor/
     dirty/preedit), windows with fixed logical rects plus scaled physical rects, launcher
     selection, search query/results, terminal lines/command, fixed task-inspector tasks,
     bounded notifications, scale (100/125/150), reduced-motion flag, spring state, and
     screen-reader announcement.
   - `ShellKey` drives a keyboard-only workflow: Launcher open/close/navigate/Enter/Escape,
     FocusNext/BackTab/Tab cycle windows, WorkspaceNext, Search/Terminal/Inspector shortcuts,
     ScaleCycle, ToggleReducedMotion, Save, DismissNotification, editor/search/terminal
     Char/Backspace/Enter, Files/Tasks arrow selection, and IME Preedit/Commit/Cancel.
2. **Editor, IME, files, search, terminal, tasks, notifications**:
   - Editor handles UTF-8 char boundaries, preedit buffer separate from content, commit inserts
     preedit chars and marks dirty, cancel clears preedit, backspace removes previous scalar;
     Save writes active file content.
   - Files window arrow-selects and Enter opens files in Editor; Search filters current-workspace
     files by ASCII case-insensitive substring and Enter opens the first result; Terminal
     executes only offline allowlisted commands (`help`, `ls`, `open <file>`, `tasks`,
     `notify <text>`, `clear`) with errors for unknown input; Task Inspector cycles fixed task
     entries; notifications are bounded (`MAX_NOTIFICATIONS=8`) with dismiss- oldest-unread.
3. **Motion, scaling, bidi, accessibility**:
   - `Spring` uses stiffness 180/damping 22 semi-implicit integration with substepped dt cap;
     `ToggleReducedMotion` snaps position to target (velocity=0, settled) and `advance_spring`
     honors reduced motion. `ScaleCycle` updates physical window rects.
   - `analyze_bidi` classifies strong RTL (Hebrew/Arabic ranges) vs LTR/unassigned runs and
     determines base direction from first strong character; `visual_text` orders runs/characters
     for display while editor and screen-reader state keep logical text intact.
   - `update_announcement` and `accessibility_elements()` expose workspace, launcher items,
     windows/focus, files, search, logical editor text, tasks and notifications for keyboard
     screen-reader navigation.
4. **Persistence via STORE (`persist_shell`/`restore_shell`)**:
   - Persist requires an empty branch (else `BranchNotEmpty`), writes each file as STORE object
     `file-N` and a versioned `session` object (`AUXSH001`, schema 1) containing workspace
     count/current/name, open-window bitmask, focused window, scale, reduced motion, active
     file, file names, editor content/cursor/dirty. Objects/session are bounded
     (`MAX_PERSIST_FILES=3`, session <=384 bytes, editor content <=256 bytes).
   - Restore validates magic/schema/bounds/UTF-8/relationships (`UnsupportedSchema`,
     `CorruptState`), reconstructs files/content/editor/windows in LAUNCHER order and applies
     persisted scale/reduced/spring target; repeated edits persist to a fresh branch and restore
     through another restart.

## Rejected Alternatives

- **Mouse-only or static UI tree**: Rejected; the workflow script is entirely keyboard-driven.
- **Treating IME preedit as committed text**: Rejected; preedit is isolated until ImeCommit and
  cleared on cancel.
- **Animated motion for reduced-motion users**: Rejected; reduced motion snaps immediately.
- **Reversing/rewriting editor text for bidi**: Rejected; logical text is preserved for editing
  and screen readers; visual run ordering is a derived view.
- **Unvalidated snapshot blobs**: Rejected; the session schema includes magic/version/bounds and
  missing/malformed/unsupported data fail explicitly.

## Invariant

- Keyboard input alone can drive launcher → open window → edit/IME/save → search/files/terminal/
  notifications/tasks → workspace switch → scale/motion toggle → persistence.
- Reduced motion never animates intermediate positions; scaling transforms logical rects by the
  exact percentage step; screen-reader/accessibility text keeps logical order for bidi content.
- Saved edits survive a STORE-backed restart with matching file/editor/window/scale/motion state;
  incompatible/corrupt snapshots never load silently.

## Verification Method

- `./build/verify.py verify-shell --out-dir target/verify-out/SHELL`:
  - `cargo fmt --check`, `cargo clippy --all-targets --offline --locked -- -D warnings`, and
    `cargo test -p auxos-shell --offline --locked -- --nocapture`.
  - `tests/shell_contract.rs` runs a complete keyboard workflow across launcher, windows, IME
    editor, files, search, terminal, notifications, task inspector, accessibility and
    workspace switching; spring/reduced-motion/scaling/bidi checks; STORE persistence/restart
    twice plus corrupt/not-empty branch errors; asserts `SHELL_DRILL status=pass ...`.
- `./build/verify.py verify-r0` includes SHELL with the other verifiers.

## Migration Trigger

Revisit this ADR when native shell windows bind directly to SURFACE mapped buffers/input and
COMP protected layers: replace fixed logical rects/scripted keys with real input/fence events
and compositor surface grants while keeping the keyboard workflow, IME/bidi/scale/reduced-motion/
screen-reader tests and persisted schema version. Add migrations when workspace/file/window
formats change.
