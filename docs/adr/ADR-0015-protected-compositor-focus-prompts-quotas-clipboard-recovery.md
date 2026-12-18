# ADR-0015: Protected Compositor Layering, Hardware-Only Attention/Approval, Quotas, Scoped Clipboard, and Recovery UI

- **Status**: Accepted
- **Date**: 2026-12-17
- **Task**: `COMP` (Release 1)
- **Owners**: Compositor & Trusted UI

## Problem

The compositor must keep system prompts and recovery controls reliable while untrusted surfaces
run in the same desktop: untrusted surfaces must not cover the protected prompt or approve
through synthetic input; focus and secure attention need deterministic provenance rules; surfaces
need bounded quotas; clipboard data must be domain-scoped and cleared when owners die; and shell
termination must leave a separate recovery UI usable.

## Decision

1. **Protected layering and hit-testing (`ui/compositor/src/lib.rs`)**:
   - System prompt (`PROMPT_SURFACE_ID=1`, rect `[0,320,640,80]`, `Layer::SystemPrompt`) and
     recovery UI (`RECOVERY_SURFACE_ID=2`, rect `[0,0,640,312]`, `Layer::Recovery`) are created
     system-owned and cannot be resized/moved/hidden/raised/destroyed by untrusted clients.
   - `hit_test(x,y)` chooses the visible surface with highest layer rank (`Normal < Recovery <
     SystemPrompt`), then highest z-order within a layer. Raising an untrusted full-screen
     surface cannot alter prompt coverage or input routing at the prompt region.
2. **Focus, secure attention, and provenance**:
   - Tab cycles visible focusable app surfaces in ascending stable-ID order with wraparound,
     skipping hidden/unfocusable/removed surfaces. Prompt visibility saves/restores prior focus.
   - Secure attention requires `HardwareTrusted`; synthetic secure attention increments
     synthetic-denial counters without entering secure mode. Secure mode raises the prompt and
     focuses it; hardware Escape cancels and hardware Enter approves/dismisses, clearing secure
     mode.
   - While prompt or recovery UI is modal/focused, synthetic Tab/Enter/Escape/Pointer events
     return `DeniedSynthetic`; only hardware-trusted input can approve/cancel prompts or
     activate recovery controls. App routing uses the focused surface (Enter) or hit-tested
     topmost surface (Pointer) when no protected prompt/recovery UI is active.
3. **Surface quotas**:
   - Bounded constants: `MAX_SURFACES=8` (including two system surfaces),
     `MAX_SURFACES_PER_CLIENT=3`, `MAX_SURFACE_PIXELS=300000`, `MAX_CLIENT_PIXELS=600000`,
     `MAX_TOTAL_PIXELS=1000000`. Creation/resize check per-surface, per-client, and total app
     pixel quotas plus surface/client counts; failures leave state unchanged. Destroying or
     shrinking surfaces releases quota immediately.
4. **Scoped clipboard**:
   - Two bounded 64-byte slots: `ClipboardDomain::Workspace` for app surfaces and
     `ClipboardDomain::System` for system surfaces. Lookup is by target surface domain, so
     untrusted apps cannot read system bytes. Surface/client destruction and shell termination
     clear matching clipboard entries.
5. **Separate recovery UI and shell termination**:
   - `terminate_shell` removes all shell-client surfaces, clears their clipboard entries,
     preserves unrelated app surfaces, marks `shell_running=false`, and activates the separate
     system recovery surface with `RecoveryAction::{RecoverSession, RestartShell, PowerOff}`.
     Recovery Tab/Enter navigation requires hardware-trusted input; synthetic attempts are
     denied; `RestartShell` marks the shell running again.

## Rejected Alternatives

- **Normal z-order stacking for system prompt**: Rejected; an untrusted raise could cover the
  prompt. Protected layers always rank above normal surfaces.
- **Prompt approval based on focused surface/input event source**: Rejected; synthetic input is
  explicitly denied for prompt/secure-attention/recovery controls.
- **Unbounded surface tables or client-only quotas**: Rejected; both per-client and total app
  pixel quotas plus surface/client caps are enforced.
- **Single undifferentiated global clipboard**: Rejected; workspace/system domains separate
  bytes and owner termination clears entries.
- **Recovery controls embedded in the shell process**: Rejected; shell termination keeps a
  separate system recovery surface focused and usable.

## Invariant

- At every point in the prompt/recovery region, hit-testing selects a system surface when
  visible; untrusted surfaces cannot cover or route input there.
- Synthetic input never activates secure attention, approves/cancels a protected prompt, or
  activates a recovery action.
- Surface/quota state and clipboard ownership change atomically or fail without mutation.
- After shell termination, unrelated app surfaces remain intact and recovery controls execute
  under hardware-trusted input.

## Verification Method

- `./build/verify.py verify-comp --out-dir target/verify-out/COMP`:
  - `cargo fmt --check`, `cargo clippy --all-targets --offline --locked -- -D warnings`, and
    `cargo test -p auxos-compositor --offline --locked -- --nocapture`.
  - `tests/compositor_contract.rs` covers horizontal coverage/raise tests, synthetic/suppressed
    approvals/secure attention/recovery actions, focus cycles, per-client/total/geometry quotas
    and release, domain clipboard isolation/clearing, shell termination/recovery navigation and
    restart, and asserts marker `COMP_DRILL status=pass ...`.
- `./build/verify.py verify-r0` includes COMP with the other verifiers.

## Migration Trigger

Revisit this ADR when native compositor integration owns real mapped surfaces/input devices:
replace modeled rectangles/scripts with surface buffer grants/fences and hardware input
provenance while keeping layer ranking, hardware-only prompt/recovery rules, quotas, clipboard
domains, and recovery invariants. When shell surfaces become multi-process mapped buffers, add
buffer-lease cleanup and shared-memory quota accounting.
