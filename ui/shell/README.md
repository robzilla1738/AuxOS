# AuxOS Release 1 — Desktop Shell Model (`ui/shell`)

`#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]` desktop shell state model and
persistence layer implementing task **SHELL**: workspaces, keyboard launcher, window
management, spring motion with reduced-motion mode, notifications, file view/search/editor,
terminal, task inspector, IME composition, scaling, bidirectional text runs, screen-reader
navigation, and persistent edits via `services/storage`.

## Behavior

- **Workspaces & files**: two default workspaces (`Personal`/`Project`) maintain independent
  files, active file, and editor content; `WorkspaceNext` cycles while preserving edits.
- **Keyboard workflow**: `Launcher` opens a 5-item launcher (`Editor`, `Files`, `Search`,
  `Terminal`, `Task Inspector`) navigated with Tab/BackTab/arrows and Enter/Escape; Tab/
  FocusNext/BackTab cycle open windows; `Search`/`Terminal`/`Inspector` shortcuts open windows;
  CloseWindow/Escape closes the focused window. Each window has logical and scaled physical
  rects.
- **Editor/IME/save**: Char inserts, Backspace deletes UTF-8 character boundaries, newline on
  Enter, `ImePreedit` buffers composition text separately, `ImeCommit` inserts committed text
  and marks dirty, `ImeCancel` clears preedit; `Save` writes editor content to the active file
  and clears dirty.
- **Files/search/terminal/tasks**: Files arrow navigation and Enter open files in Editor; Search
  filters current-workspace file names/content case-insensitively and Enter opens the first
  result; Terminal executes allowlisted offline commands (`help`, `ls`, `open <file>`, `tasks`,
  `notify <text>`, `clear`) and rejects unknown commands; Task Inspector shows fixed task
  status entries with keyboard selection; notifications are bounded and dismissible.
- **Motion/scaling/bidi/accessibility**: `Spring` integrates stiffness/damping with `advance_spring`
  (intermediate motion) and snaps immediately when reduced motion is enabled; `ScaleCycle`
  steps 100/125/150% and updates window physical rects; `analyze_bidi`/`visual_text` produce
  directional runs and visual ordering while editor/screen-reader state keeps logical text;
  `screen_reader_announcement` and `accessibility_elements()` expose focus/window/workspace/
  file/search/editor/task/notification order.
- **Persistence**: `persist_shell` requires an empty STORE branch, writes one STORE object per
  file (`file-0..2`) and a versioned (`AUXSH001` schema 1) session object (`session`) capturing
  workspace/count/name, open-window bitmask, focused window, scale, reduced motion, active
  file, editor content/cursor/dirty; `restore_shell` validates magic/schema/bounds/UTF-8 and
  reconstructs windows/rectangles/state. Rejected writes/missing sessions return explicit
  errors (`BranchNotEmpty`, `UnsupportedSchema`, `CorruptState`, `StateTooLarge`).

## Verification

```sh
./build/verify.py verify-shell --out-dir target/verify-out/SHELL
cargo +stable clippy -p auxos-shell --all-targets --offline --locked -- -D warnings
cargo +stable test -p auxos-shell --offline --locked -- --nocapture
```

Prints:

```
SHELL_DRILL status=pass keyboard_workflow=1 launcher=1 windows=1 files=1 search=1 editor=1 terminal=1 task_inspector=1 notifications=1 workspaces=1 ime=1 scaling=1 bidi=1 screen_reader=1 reduced_motion=1 persistence_restart=1 store_branch=1
```

## Temporary Scaffolding / Removal Plan

This is a deterministic desktop model over the virtual STORE service and platform contract; it
does not render pixels or read physical input. When the native compositor/shell process is
integrated with SURFACE display/input endpoints and real storage, keep the keyboard workflow,
IME/bidi/scale/accessibility/motion invariants and persisted schema/validation tests while
replacing scripted keys and virtual branch snapshots with real input events and supervised
services. The persistence format is versioned for explicit migration.
