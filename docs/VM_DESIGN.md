# AuxOS VM Preview Desktop Design

The VM preview desktop is a flat, calm, windowed shell rendered at 640×400 logical
pixels by the unprivileged Ring-3 Rune process (`runtime/auxos/src/vm_desktop.rs`)
with palettes from `runtime/auxos/src/vm_theme.rs`. It reads as a real desktop OS —
lock screen, menu bar, desktop icons, overlapping movable windows with title bars,
a centered dock, app launcher overlay, approval modal, and a pointer — while staying
clean, minimal, and free of neon gradients, glows, shadows, or blur.

> Scope: this documents the implemented VM developer preview UI. It makes no
> physical-hardware or production-compositor claim. The workspace is unlocked through
> the local lock screen and stored encrypted through `VaultFs`; the protected band
> is still painted by the untrusted Ring-3 desktop process, so it is design intent
> rather than a kernel-enforced compositor boundary.

## 1. Visual Principles

- **Calm daylight light theme (default).** A soft sky canvas (`#CDE1F5`) with flat
  layered cloud banks, frosted white translucent chrome, white cards, deep navy ink
  (`#122033`), and one blue accent (`#1F6FEB`).
- **Midnight dark theme (optional).** Deep blue-graphite canvas (`#0F141C`) with
  subtle night cloud shapes, translucent slate chrome, `#1A202B` surfaces, soft
  cool ink (`#EAF0F8`), and a gentle sky-blue accent (`#7CB7FF`).
- **Reserved high-contrast palette.** `Theme::high_contrast()` exists in
  `vm_theme.rs` (pure black surfaces, white borders/ink, yellow accent) but is not
  selectable from Settings.
- **Flat only.** Solid fills, 1 px borders, pastel card tints, and simple tinted
  panels. No gradients, neon colors, glows, shadows, or blur. Rune stores
  `Instance::fill` as premultiplied sRGB, so the few translucent tokens
  (`sky_cloud`, `menu_bar`, `dock_bg`) store `rgb * alpha` with `a` in the last
  lane. Everything else is opaque.
- **Colorful rounded-square app icons.** Eight fixed app tiles share one palette
  across light/dark themes (each with a white or dark monogram >= 4.8:1 contrast):
  Home blue `#2563EB` (`H`), Notes amber `#F2C14E` (`N`), Files blue `#1E75B8` (`F`),
  Terminal near-black `#1F2630` (`>_`), Draft orange `#E08A3E` (`D`), Settings slate
  `#56667C` (`S`), System violet `#5B4BD6` (`i`), Grant red `#C13A4C` (`G`).
- **One system-owned protected band.** The bottom 28 px (`y = 372..400`) uses the
  warm sand `protected_bg`/`protected_border`/`protected_ink` triple in every theme.
  It is drawn last, after the pointer and every overlay, so untrusted content,
  windows, dock, menu bar, lock card, modal, and pointer never overlap it.

Verified contrast highlights (WCAG relative luminance): light `ink`/`surface`
16.40:1, `ink_muted`/`surface` 7.09:1, `ink_subtle`/`surface` 5.02:1,
`accent`/`surface` 4.63:1; dark `ink`/`surface` 14.25:1,
`ink_muted`/`surface` 7.93:1, `ink_subtle`/`surface` 5.83:1,
`accent`/`surface` 7.84:1; protected band light 8.52:1, dark 10.62:1.

## 2. Palette Tokens (`vm_theme.rs`)

| Token | Light | Dark | High contrast | Used for |
| --- | --- | --- | --- | --- |
| `canvas` | `#CDE1F5` | `#0F141C` | `#000000` | Wallpaper base |
| `sky_haze` | `#DFECF9` | `#17202E` | `#000000` | Lower rounded horizon haze |
| `sky_cloud` | `[0.62, 0.62, 0.62, 0.62]` premult. | `[0.018, 0.022, 0.029, 0.03]` premult. | transparent | Flat cloud banks |
| `surface` | `#FFFFFF` | `#1A202B` | `#000000` | Windows, cards, editor panes, menu pill, overlays |
| `surface_muted` | `#EDF3FA` | `#222A37` | `#111111` | Nested panels (list column, terminal, preview, inactive chips) |
| `sidebar` | `#DCE9F8` | `#151B25` | `#0A0A0A` | Reserved accent surface token (not painted) |
| `menu_bar` | `[0.86, 0.86, 0.86, 0.86]` premult. | `[0.059, 0.076, 0.107, 0.88]` premult. | `#000000` | Frosted top menu bar |
| `window_bar` | `#F6FAFD` | `#202732` | `#0A0A0A` | Window title bar strip |
| `dock_bg` | `[0.80, 0.80, 0.80, 0.80]` premult. | `[0.077, 0.097, 0.129, 0.82]` premult. | `#0A0A0A` | Translucent dock card |
| `border` | `#C2D3E6` | `#323D4E` | `#FFFFFF` | 1 px card/window/dock outlines, dividers, hairlines |
| `border_strong` | `#7C94AF` | `#6A7C93` | `#FFFFFF` | Active window outline, inactive dots, inactive dock dot |
| `ink` | `#122033` | `#EAF0F8` | `#FFFFFF` | Primary text, titles, desktop labels, pointer |
| `ink_muted` | `#455A73` | `#A8B6C9` | `#E8E8E8` | Secondary text, menu bar labels, inactive titles |
| `ink_subtle` | `#5B718B` | `#8B9CB1` | `#D0D0D0` | Hints, fine metadata |
| `accent` | `#1F6FEB` | `#7CB7FF` | `#FFE066` | Focus borders, focused/selected text, caret, active dock dot, pill dot |
| `accent_on` | `#FFFFFF` | `#0A1A2E` | `#000000` | Text on accent buttons |
| `accent_soft` | `#E3EEFC` | `#1B2E47` | `#1A1A1A` | Focused card/toggle/button fills, selected rows |
| `protected_bg` | `#F5EAD4` | `#2E271B` | `#141005` | System approval band fill |
| `protected_border` | `#A67C3D` | `#967640` | `#FFD84D` | Band top hairline |
| `protected_ink` | `#553D17` | `#EAD9B7` | `#FFE9A8` | Band copy |
| `success_bg` / `success_ink` | `#E2F3E8` / `#1C6B46` | `#1A2D26` / `#9ED4B0` | `#06210F` / `#8CF0B0` | `On disk`, `Saved`, `Grant: GRANTED`, granted capabilities |
| `danger_bg` / `danger_ink` | `#FBE6E9` / `#A12736` | `#332023` / `#E7ADA8` | `#2A0A0A` / `#FFA8A8` | `Grant: REVOKED`, corrupt/tamper and lock errors |
| `focus_ring` | `#1F6FEB` | `#8FC1FF` | `#66D9FF` | Reserved focus-ring token (not painted) |
| `card_tints[0..4]` | `#FFF7E5`, `#E9F2FC`, `#EAF5EE`, `#FCEFF1` | `#2A2519`, `#1A2635`, `#1A2B24`, `#2E2024` | `#111111` ×4 | Home widget cards: Notes, Terminal, Draft, Grant |

Active-window traffic lights use fixed macOS-style colors (`#FE5F57`, `#FEBC2E`,
`#28C840`); inactive windows paint all three in `border_strong`. The pointer uses
`ink` with a `surface` outline.

## 3. Layout Constants and Geometry (`vm_desktop.rs`)

| Constant | Value | Meaning |
| --- | --- | --- |
| Canvas | 640×400 | Presentation size (`WIDTH`, `HEIGHT`) |
| `MENU_H` | 24.0 | Top menu bar height |
| `DOCK_Y`, `DOCK_H` | 328.0, 40.0 | Dock card top and height (bottom 368) |
| `PROTECTED_Y` | 372.0 | Protected band top; 28 px tall (`372..400`) |
| `WINDOW_TITLE_H` | 26.0 | Window title-bar height |
| `WINDOW_W`, `WINDOW_H` | 496.0, 276.0 | Default/floating window size |
| `MAX_WINDOWS` | 4 | Visible window limit |
| `APPS_BUTTON_RECT` | `[440, 2, 38, 20]` | Menu-bar `Apps` button |
| `NET_CHIP_RECT` | `[486, 3, 58, 18]` | Menu-bar `Net off` chip |
| `APPS_PANEL` | `[96, 44, 448, 276]` | Apps overlay panel |
| `APP_ROW_H`, `APP_MAX_ROWS` | 18.0, 10 | Apps overlay row height and visible row cap |
| `EFFECT_CARD` | `[96, 56, 448, 244]` | Effect approval modal card |
| `LOCK_CARD` | `[172, 64, 296, 264]` | Lock/setup card |
| `SYSTEM_TABS` | 5 tabs, height 24 | Tasks, Grants, Effects, Audit, Snapshots |
| Desktop icons | 38×38 | Six icons at `(14 + col·48, 42 + row·68)`, 2 columns × 3 rows |
| Dock icons | 28×28 | Eight icons at `(176 + index·37, 333)` inside the `(159, 328, 322, 40)` dock, radius 16 |
| Window content/body | 470×229 | `body_rect()` of a floating window: `[x + 13, y + 36, 470, 229]` |

Menu bar items: `AuxOS` at `x = 14`, active app label at `x = 58`, decorative
`File  Edit  View  Window  Help` labels at `x = 122`; centered workspace pill
(`N notes · M files`, min width 116) at `x = 320`; `AuxFS` dot at `x = 556`,
`AuxFS` label right-aligned at `x = 594`, elapsed clock right-aligned at `x = 632`;
`Apps` button at `[440, 2, 38, 20]`; `Net off` chip at `[486, 3, 58, 18]`. The
pill, `Apps` button, `Net off` chip, `AuxFS` status, and clock are positioned
independently in the 640 px bar.

Overlay and app-control geometry (relative to window `body = [bx, by, bw, bh]`):

- **Apps overlay rows:** `[96 + 8, 44 + 38 + row·18, 448 - 16, 17]` for up to 10
  rows; footer divider at `y = 44 + 276 - 42`, footer hint at `y = 44 + 276 - 34`.
- **Effect modal buttons:** Deny `[194, 258, 120, 28]`, Approve `[326, 258, 120, 28]`
  (`EFFECT_CARD.x + 98/+230`, `y + 202`); preview panel
  `[110, 152, 420, 96]`.
- **Lock card fields/button:** Passphrase field `[x + 20, y + 95, 256, 30]`;
  Confirm field (setup only) `[x + 20, y + 148, 256, 30]`; submit button
  `[x + 20, y + 197, 256, 32]`; error line at `y + 185`; hint at `y + 242`.
- **System tabs:** five equal-width tabs across `body.w` with 4 px gaps, height 24
  at `body.y`; tab content area `[bx, by + 32, bw, bh - 32]`.
- **Home cards:** 2×2 grid, card width `(body.w - 10) / 2`, height 62 at
  `(body.x + col·(w + 10), body.y + 74 + row·70)`.
- **Draft button:** `[body.x + 12, body.y + 104, 136, 28]`.
- **Settings toggle:** `[body.x + 12, body.y + 16, body.w - 24, 42]`.
- **Grant buttons:** three 30 px buttons at `y = body.y + 128`, `x = body.x + 16`,
  width `(body.w - 48) / 3`, 8 px gaps; keyboard hint card starts at `y = body.y + 168`.

Current source type sizes (px): app icons use 13 bold monograms in 38×38
desktop tiles and 10 bold in 28×28 dock tiles, with 9 semibold desktop labels; window
titles are 11 semibold (inactive `ink_muted`), menu `AuxOS` 12 bold, active app label
10.5 semibold, decorative menu labels 8.5, pill 8.5, `AuxFS` 9, clock 10 semibold,
`Apps` 8.5 semibold, and `Net off` 8 semibold. Lock screen: `AuxOS` 22 bold, subtitle
10.5, field labels 8.5, field text 10/12, error/hint 8.5, button 10.5. Effect modal:
title 13 bold, countdown 9, origin 9.5, summary 9, target 9, detail 8.5, preview 9,
buttons 10. Home: title 17, card titles 13, descriptions 9.5, footer 9. Notes editor
10.5 with 9–11 labels; Files names 9.5 and metadata 8.5–11; Terminal output/prompt
9.5 and hint 8.5; Draft/Settings/System rows 8–11 with System tabs 9; Grant title 15,
counts 10, buttons 10, hints 8.5–9.

## 4. Shell Anatomy and Z-Order

Render order from bottom to top: wallpaper; if locked, the lock screen (no desktop
icons, windows, dock, menu bar, overlays, or pointer); otherwise desktop icons,
windows back to front, dock, menu bar, Apps overlay (if open), effect approval modal
(if pending), pointer (if visible and active); then the protected approval band
always last.

1. **Wallpaper.** `canvas` fill, a large rounded `sky_haze` horizon shape
   `[-40, 232, 720, 190]` radius 95, and five flat low-alpha `sky_cloud` rounded
   banks: `[-80, 244, 330, 160]` r80, `[150, 294, 340, 110]` r55,
   `[372, 226, 340, 168]` r84, `[18, 190, 176, 60]` r30, and
   `[452, 188, 170, 54]` r27. No gradients or textures.
2. **Lock/setup screen.** A centered `surface` card `[172, 64, 296, 264]` radius 16
   with `border_strong`: `AuxOS` title (22 px bold), subtitle `Create passphrase`
   or `Unlock workspace`, divider, `Passphrase` field (and `Confirm passphrase` in
   setup), masked input (up to 28 visible `*` plus caret), inline red error line
   (validation, `Incorrect passphrase`, `Auth record is corrupt; workspace locked`,
   `Kernel entropy unavailable; workspace cannot be created`, or lockout countdown),
   `Set passphrase` / `Unlock` accent button, and hint
   `Type · Tab: next field · Enter: set · Esc: clear` (setup) or
   `Type · Enter: unlock · Esc: clear` (unlock). Mouse input is ignored while locked.
3. **Desktop icons.** Six 38×38 colorful rounded-square icons in two columns on the
   left: Notes, Files, Terminal, Draft, Settings, Grant; labels centered beneath in
   9 px semibold `ink`. A click opens or raises the app.
4. **Windows, back to front.** Rounded 12 px `surface` cards with 1 px border
   (`border_strong` when active, else `border`). Title bar: `window_bar` strip
   (radius 11), 1 px `border` hairline, three 9 px traffic lights at
   `(x+12, y+8.5)`, `(x+27, y+8.5)`, `(x+42, y+8.5)`, and a centered 11 px semibold
   title (`ink` active, `ink_muted` inactive). App content renders in `body_rect()`.
5. **Dock.** Centered translucent `dock_bg` card `(159, 328, 322, 40)`, radius 16,
   1 px `border`, with all 8 app icons at `(176 + index·37, 333, 28, 28)`. Running
   or minimized apps show a 4×2.5 dot at `y = 361`: `accent` for the active app,
   `border_strong` otherwise. Dock sits 4 px above the protected band and windows
   clamp above it.
6. **Menu bar (drawn after windows/dock).** Full-width 24 px translucent `menu_bar`
   with a 1 px `border` hairline at `y = 23`.
   - Left: `AuxOS` 12 px bold `ink`, active app label 10.5 px semibold `ink_muted`,
     decorative `File  Edit  View  Window  Help` 8.5 px labels. Menus are labels
     only and have no dropdowns.
   - Center: frosted pill `surface` + `border`, radius 9, auto-width (min 116)
     centered at `x = 320`, with a 5 px `accent` dot and `N notes · M files`.
   - Right: 5 px storage dot (`success_ink` when the vault is disk-backed, else
     `ink_subtle`), `AuxFS` label, 10 px semibold elapsed `mm:ss` clock, then the
     `Apps` button (`accent_soft` + `accent` while open, else `surface_muted` +
     `border`) and the static offline `Net off` chip (`surface_muted` +
     `border_strong`, muted dot). The network chip reflects that this preview has no
     live network stack, even though the kernel can probe a virtio-net device.
7. **Apps overlay (drawn above the menu bar).** Rounded `surface` panel
   `[96, 44, 448, 276]` radius 12 with `border_strong`; `Apps` title, right-aligned
   `N builtin · M installed` count, divider, up to 10 visible rows scrolled around
   the selection, footer divider, hint `Up/Down select · Enter open · Esc close`
   (replaced by the bounded launch status message when an entry cannot launch), and
   the copy `Built-in views run in-desktop; installed packages show manifest status
   only.` Rows show the entry title/version and status; selected rows use
   `accent_soft` + `accent`. See §5 for entries.
8. **Effect approval modal (drawn above the Apps overlay).** Rounded `surface` card
   `[96, 56, 448, 244]` radius 12 with `border_strong`, shown while a draft or
   snapshot-restore approval is pending: `Approve effect?` title, right-aligned
   `Review within Ns` countdown (60 s request TTL), divider, `Origin: ... · Kind:
   ...`, `Summary: ...`, target line, digest/detail line, muted preview panel
   `[110, 152, 420, 96]` (wrapped draft preview or snapshot-restore description),
   and two 120×28 buttons `Deny` (focused by default) and `Approve`. Focused button
   uses `accent_soft` + `accent`.
9. **Pointer (drawn after modal, before the protected band).** Flat arrow made of
   stacked rows plus a short tail, outlined by a 1 px `surface` border, filled with
   `ink`. Hidden while the desktop is locked, hidden until the first mouse event,
   hidden on any keyboard input, and auto-hidden after 2 s without pointer input.
   Clamped to `x = 0..639`, `y = 0..371`.
10. **System-owned protected approval band (drawn last).** Full-width
    `(0, 372, 640, 28)` in `protected_bg` with a 1 px `protected_border` top line.
    Contains `SYSTEM APPROVAL` (9 px bold, `x = 14`), `Hardware-trusted input only ·
    synthetic approval rejected` (9 px regular, `x = 112`), and right-aligned
    `Preview` (`x = 626`) in `protected_ink`. Painted after the pointer and every
    overlay so the band is always topmost; pointer clicks at `y >= 372` are ignored
    and the pointer cannot move into the band.

## 5. Window Model, Overlays, and Input

- **Creation/cascade.** New windows use `slot = index % 4`, placed at
  `(104 + slot·8, 32 + slot·3)` — slots `(104,32)`, `(112,35)`, `(120,38)`,
  `(128,41)` — so up to four visible windows stay distinct and their bottom edge
  clears the dock (`328`). When a fifth app opens, the oldest window is closed and
  the new window takes the next modulo slot. Opening an app that already has a
  window removes and re-pushes it as the active top window without moving it.
- **Title-bar controls.**
  - Red dot hit `[x+9, y+7, 14, 14]`: close the window (saves Notes first, emits
    `close_window` audit, focuses the new top window's app).
  - Yellow dot hit `[x+25, y+7, 14, 14]`: minimize — removes the window, records the
    app in `minimized`, saves Notes, emits `minimize_window`; the dock shows a dot
    and clicking it (or `F1`–`F8`) reopens the app.
  - Green dot hit `[x+41, y+7, 14, 14]`: toggle maximize — maximized geometry is
    `(8, 28, 624, 296)`; un-maximizing rebuilds the default `496×276` window.
  - Title bar elsewhere: raise window and start drag. Drag clamps `x` to
    `0..(640-w)` and `y` to `24..(328-h-6)` (bottom stays 6 px above the dock).
    Releasing after movement emits `AUXOS_VM_WINDOW status=moved app=... x=... y=...`.
- **Lock screen.** Keyboard only: printable ASCII edits the focused field,
  `Backspace` deletes, `Esc` clears both fields, `Tab` switches Pass/Confirm during
  setup, `Enter` submits. First-run setup requires 8–128 ASCII characters and a
  matching confirmation; the desktop derives the `auth` record with PBKDF2 and
  creates the encrypted workspace. Unlock failures count attempts in `vm_session`
  (3 free attempts, then deterministic 30 s lockout doubling up to 300 s); a
  malformed or unreadable `auth` file fails closed into the corrupt-auth locked
  state and cannot be overwritten by setup.
- **Apps overlay.** Open with a click on the menu-bar `Apps` button or the Terminal
  `apps` command; close with `Esc`, a click on the Apps button, or a click outside
  the panel. `Up`/`Down` move the selection with wrap-around and scrolling,
  `Enter` activates, and clicking a row selects and activates it. Entries come from
  `vm_launcher`: the eight built-in preview views (Home, Notes, Files, Terminal,
  Draft, Settings, System, Grant; status `in-desktop preview view`) followed by
  installed `app_<name>.manifest` files validated with `vm_app_manifest`. Valid
  installed manifests appear as `installed package manifest` service entries, and
  malformed, unreadable, oversized, or name-mismatched manifests stay visible as
  `Unavailable` entries with bounded reasons. Activating a built-in view opens the
  corresponding in-desktop window (`AUXOS_VM_LAUNCH status=opened`); service and
  unavailable entries report honestly that separate process launch is not available
  in this preview (`status=not_launched`). No installed package is executed.
- **Effect approval modal.** While pending, the modal captures input before any
  window shortcut: `Left`/`Right`/`Tab` toggle focused button, `Enter` activates
  the focused button (`Deny` by default), and `Esc` denies. Clicking `Deny` or
  `Approve` activates that button; clicks elsewhere are ignored. Approving or
  denying resolves the pending `draft_apply` or `snapshot_restore` effect. Pending
  requests expire after the 60 s TTL and are reported as expired.
- **Keyboard.** `F1`–`F8` open or raise Home, Notes, Files, Terminal, Draft,
  Settings, System, Grant (scancodes map to `0x201..0x208` in kernel `input.rs`).
  `Esc` saves Notes and closes the top window when no overlay/modal is pending;
  `1`–`8` open apps only when no windows are open. Per-app keys:
  - **Home:** `Tab` cycles the four cards, `Enter` opens; mouse click opens a card.
  - **Notes:** `Tab` cycles `.md` notes; printable ASCII edits, `Backspace`,
    `Enter`, `Left`/`Right` move/edit; mouse click selects a note. Corrupt files
    load read-only with save/autosave blocked.
  - **Files:** `Up`/`Down` select, `Enter` opens `.md` files in Notes; mouse click
    selects a row.
  - **Terminal:** printable ASCII up to 200 bytes, `Backspace` edits, `Enter` runs;
    typed characters are redacted in `AUXOS_VM_KEY` markers.
  - **Draft:** `Enter`/`Space` proposes `draft.md` (requires modal approval),
    `X`/`x` clears the in-memory draft (and denies a pending draft proposal); mouse
    click activates `Create draft`.
  - **Settings:** `Enter`/`Space` or click toggles light/dark and persists
    `settings.cfg`.
  - **System:** `Tab`/`Right` advances and `Left` reverses the five tabs; on
    Snapshots, `Up`/`Down` selects, `S` saves the next `sN` snapshot, and `Enter`
    proposes restoring the selected snapshot (requires modal approval).
  - **Grant:** `Tab` cycles Read document / Increment counter, `Enter` activates,
    `R` toggles the grant; mouse clicks hit the read, counter, and revoke/restore
    buttons.
- **Pointer.** PS/2 relative deltas and buttons 0/1/2; left button only. Click
  behavior: modal buttons; Apps button/overlay rows; window raise; title-bar
  controls/drag; app body; dock icon; desktop icon. Clicks at `y >= 372` are
  rejected. Pointer visibility auto-hides and reappears on motion/button activity.
- **Persistence and encryption.** `Desktop::new` opens the AuxFS v2 raw partition
  (or an in-memory fallback for ISO), reads the raw `auth` record, and starts
  locked. Unlocking derives the data key and wraps storage in `VaultFs`; every
  workspace file (notes, `settings.cfg`, `draft.md`, terminal files, `audit.log`,
  and snapshot chunks/indexes) is stored as a name-bound XChaCha20-Poly1305
  envelope, and the `auth` record is hidden from listings. Writes fail closed if
  kernel entropy is unavailable; corrupt/tampered files report errors and are never
  silently overwritten or auto-repaired. Settings theme persists in encrypted
  `settings.cfg` (`theme=light` / `theme=dark`), Notes autosave after 700 ms idle
  and on note switch, app switch, minimize/close, and `Esc`, and actions append to
  the encrypted persistent `audit.log`.

## 6. Apps Inside Windows

- **Home.** Overview card (`Local workspace`, subtitle, `On disk` / `In memory`
  badge, `N notes · M files` footer) and a 2×2 widget grid for Notes, Terminal,
  Draft, and Grant. Each widget uses its pastel `card_tints` fill and radius 10;
  the keyboard-focused widget switches to `accent_soft` + `accent` border. `Tab`
  cycles the four widgets, `Enter` or a click opens the chosen app. Footer shows
  `N notes · M files`.
- **Notes.** Left notes list (`.md` files, up to 8 visible scrolling rows,
  `accent_soft` selection), right editor card (`welcome.md` etc., `Saved` /
  `Editing…` / `Corrupt file` status, wrapped content, caret, and hint
  `Tab: next note · Esc: desktop · autosave on`). Typing edits the current note
  with cursor movement, backspace, and Enter for newline. A corrupt/tampered note
  shows `Workspace file corrupted` with `Autosave and save are blocked` and stays
  read-only until another note is selected.
- **Files.** Left `Workspace files` list with name (measured ellipsis truncation)
  and human-readable size (`B` under 10,000 bytes, rounded `K` under 1,000,000,
  tenths `M` above); right preview card with file name, byte size/age metadata,
  divider, and wrapped preview text. `Up`/`Down` select, `Enter` opens `.md` files
  in Notes. Corrupt files show `Workspace file corrupted` with
  `Preview unavailable; file left untouched.`; missing files show `File not found`.
- **Terminal.** `AuxFS shell` panel with bounded output history, accent `~ %`
  prompt flowing after the last visible output line (clamped near the footer),
  accent caret after the measured input text, and hint line
  `help · ls · cat · write · echo · clear · snap · apps · uptime`. Commands:
  `help`, `ls`, `cat <name>`, `write <name> <text...>`, `echo <text...> > <name>`,
  `snap save <name>` / `snap list` / `snap restore <name>` / `snap delete <name>`
  (chunked encrypted snapshots; restore only proposes an effect), `apps` (opens the
  Apps overlay and lists builtin/installed entries), `about`, `tasks`, `date`,
  `uptime`, `clear`. Output is emitted to serial only as non-leaking digest markers
  (`op=... output_len=... output_sha256=... first_len=... first_sha256=...`).
- **Draft.** Left `Local draft` panel with description (`Propose markdown notes for
  draft.md. Deterministic and offline; requires approval.`), `Create draft` accent
  button, up to four notes-shortlist lines, and hint `Enter: propose · X: clear`.
  Right `draft.md` preview renders the deterministic assembled markdown from up to
  6 notes; while a proposal is pending it shows a `Pending review · effect #N` row,
  otherwise `Proposed draft awaiting approval.` / `No draft yet.` When content
  exceeds visible rows a right-aligned `+N more lines` indicator appears in the
  card header. The draft is written to encrypted `draft.md` only after modal
  approval.
- **Settings.** `Appearance` toggle (focused style `accent_soft` + `accent` border)
  showing `Daylight sky` / `Graphite dark` with `Light` / `Dark` at right and hint
  `Enter or click switches between light and dark.` plus a status table: `Storage`
  (`Persistent AuxFS disk` / `In-memory fallback`), `Input` (`PS/2 keyboard and
  pointer`), `Isolation` (`Unprivileged Ring-3 desktop`), `Network` (`Not enabled
  in this preview`), and footer `Notes and settings persist to AuxFS with the raw
  disk image.` `Enter`/`Space`/click toggles the theme and persists encrypted
  `settings.cfg` without overwriting a corrupt file.
- **System.** Five tabs (`Tasks`, `Grants`, `Effects`, `Audit`, `Snapshots`) with a
  `surface` content card below:
  - **Tasks:** `Preview registry` with `static definitions · not processes`;
    `Desktop shell` active, six built-in views available, and the static
    `vm_supervisor` preview services (`storage`, `supervisor`, `network`) shown as
    `defined · not started · <elf>`.
  - **Grants:** `Preview capabilities` listing the preview grant table
    (`storage.read`, `storage.write`, `display.present`, `input.read`,
    `input.mouse`, `clock`, `log` granted; `network.client` denied (offline)) and
    the note that the Grant app is a simulated document-grant demo.
  - **Effects:** `Effect requests` with `total N`; counts line
    `proposed · approved · denied · applied · expired`; newest decided requests as
    `#NNN <state> <kind> · origin=<app> · <summary>` fitted by measured truncation.
  - **Audit:** two full-width sections — `Action audit` (`N entries`, newest first,
    `#seq result action detail`, denied/error rows in `danger_ink`) above `Effect
    audit` (`N events`, newest first, `#seq id=... action detail`). Both use
    measure-fitted truncation across the full inner width.
  - **Snapshots:** `Workspace snapshots` with `N saved`, selectable rows showing
    `name` and `bytes · ticks · chunks`, hint
    `S to save · Enter to restore · Up/Down select`, and empty-state
    `No snapshots yet. Press S to save the workspace.`
- **Grant.** Hero card (`Document grant`, subtitle, `Grant: GRANTED` / `REVOKED`
  badge, counts line `Reads allowed N  Access denied N  Counter N`, last status).
  Three equal-width 30 px action buttons with symmetric 16 px card inset and 8 px
  gaps: `Read document`, `Increment counter`, `Revoke grant` / `Restore grant`
  (`accent_soft` + `accent` for the focused button among the first two).
  Keyboard hint card below: `Tab cycles focus · Enter activates · R toggles grant ·
  Esc closes window` and `Revoking bars new document reads while the unrelated
  counter keeps working.` `Esc` saves and closes the top window through the normal
  window path.

## 7. Files

- `runtime/auxos/src/vm_desktop.rs` — shell, lock screen, window manager, overlay,
  effect modal, input handling, render, and app wiring.
- `runtime/auxos/src/vm_theme.rs` — palette tokens and theme variants.
- `runtime/auxos/src/vm_editor.rs`, `vm_terminal.rs`, `vm_assistant.rs` — app models.
- `runtime/auxos/src/auxfs.rs` — crash-consistent AuxFS v2 client (journal, dual
  superblocks, CRC-32, bitmaps, per-file extent lists, deletion reclaim).
- `runtime/auxos/src/vm_vault.rs`, `vm_crypto.rs`, `vm_session.rs`,
  `vm_vault_fs.rs` — auth record, crypto primitives, login/session state, encrypted
  workspace wrapper.
- `runtime/auxos/src/vm_effects.rs`, `vm_audit.rs`, `vm_snapshot.rs`,
  `vm_snapshot_store.rs`, `vm_launcher.rs`, `vm_app_manifest.rs`,
  `vm_supervisor.rs` — approval queue, persistent audit log, snapshot codec and
  chunked store, launcher manifest registry, and static preview service registry.
- `runtime/auxos/src/surface_inspector.rs` — earlier single-window inspector surface
  retained for the surface tests; it is not the VM preview desktop.
- Library-only modules not wired into the desktop or Ring-3 services:
  `vm_storage_service.rs`/`vm_storage_client.rs` with `vm_fs_proto.rs`,
  `vm_display_proto.rs`, `vm_net_policy.rs`, and `vm_upgrade.rs` (see
  [VM_MODULES.md](VM_MODULES.md)).
