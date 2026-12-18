# AuxOS Release 1 — Protected Compositor Policy (`ui/compositor`)

`#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]` fixed-capacity compositor state
model implementing task **COMP**: focus, secure attention, protected prompts, surface quotas,
input provenance, scoped clipboard, and a separate recovery UI.

## Behavior

- **Protected prompt / untrusted coverage**: fixed system surfaces live in `Layer::SystemPrompt`
  and `Layer::Recovery` above `Layer::Normal` app surfaces. `hit_test(x,y)` always selects the
  topmost visible surface by layer rank then z-order, so an untrusted full-screen app cannot
  cover or route input at the prompt center `[0,320,640,80]` even when raised. System surfaces
  cannot be resized, moved, hidden, raised-over, or destroyed by untrusted clients
  (`SystemOwned`).
- **Focus and secure attention**: Tab cycles visible focusable app surfaces in stable ID order
  (wrapping); hidden/destroyed surfaces are skipped. Secure attention is hardware-trusted only
  (`SyntheticScripted` denied), raises the protected prompt, and locks interaction to it until
  hardware approval/cancel; prompt dismissal restores focus to the prior live surface (or
  recovery if active).
- **Protected approval provenance**: while the prompt is visible, approval (`Enter`) and cancel
  (`Escape`) require `InputProvenance::HardwareTrusted`; synthetic Enter/Tab/Pointer/Escape
  return `DeniedSynthetic` and increment synthetic-denial counters without approving, hiding, or
  routing to untrusted surfaces.
- **Surface quotas**: `MAX_SURFACES=8`, `MAX_SURFACES_PER_CLIENT=3`, `MAX_SURFACE_PIXELS=300000`,
  `MAX_CLIENT_PIXELS=600000`, `MAX_TOTAL_PIXELS=1000000`. Creation/resize enforce per-surface,
  per-client, and total pixel quotas plus surface/client caps; destroying/resizing releases
  quota; invalid or off-viewport geometry fails with `InvalidRect`.
- **Domain-scoped clipboard**: one bounded (64-byte) workspace slot and one system slot.
  Untrusted surfaces use the workspace domain and cannot read system clipboard bytes; copying
  clears/replaces the domain slot. Terminating/destroying a surface/client clears any clipboard
  entry owned by it.
- **Separate recovery UI**: `terminate_shell` removes all shell-client surfaces, clears its
  clipboard entry, preserves unrelated app surfaces, marks the shell stopped, and activates the
  separate system recovery surface (`RecoveryAction`: `RecoverSession`, `RestartShell`,
  `PowerOff`). Hardware Tab/Enter navigate and execute recovery controls; synthetic activation
  is denied; `RestartShell` resumes `shell_running`.

## Verification

```sh
./build/verify.py verify-comp --out-dir target/verify-out/COMP
cargo +stable clippy -p auxos-compositor --all-targets --offline --locked -- -D warnings
cargo +stable test -p auxos-compositor --offline --locked -- --nocapture
```

Prints:

```
COMP_DRILL status=pass untrusted_cover=blocked synthetic_approval=denied secure_attention=hardware_only focus_cycles=2 surface_quotas=enforced clipboard_scoped=1 clipboard_cleared=1 shell_termination_recovery=usable recovery_action=restart_shell recovery_ui=separate
```

## Temporary Scaffolding / Removal Plan

This crate is a deterministic policy model for the Release 1 compositor contract; it does not
own physical display hardware. When the native compositor/display service is wired to the
SURFACE display/fence path and real input devices, keep the protected-layer, provenance, quota,
clipboard-domain, and recovery-UI invariants and replace scripted events/surfaces with mapped
buffer grants and live input endpoints.
