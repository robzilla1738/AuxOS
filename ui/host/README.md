# AuxOS Release 0 — Rune Host Fixture (`ui/host`)

Standalone host fixture for AuxOS task **RUNE** (Release 0 — First Light), pinned to upstream [`anomalyco/rune`](https://github.com/anomalyco/rune) commit `4c14c01bdb1f54414f6956e2702d1a62677fbc49`.

## Contents

- [`src/inspector.rs`](src/inspector.rs) — Grant Inspector Rune view, fixed-step `VirtualClock`, declared action dispatch, input provenance checks, and strict protected approval region layout validation.
- [`src/raster.rs`](src/raster.rs) — Deterministic single-threaded `rune_cpu_boot::CpuPainter` software rasterizer with bundled `Inter` font (`system_fonts(false)`, `FontSmoothing::Windfoil`), PPM/PNG encoders, and SHA-256 hashing.
- [`src/harness.rs`](src/harness.rs) — Fixed-clock keyboard script driver (`Tab`, `Enter`, supervisor `RevokeDocumentGrant`, post-revoke denial + counter responsiveness check) and canonical JSON fixture builder.
- [`src/bin/export_fixture.rs`](src/bin/export_fixture.rs) — CLI exporting `semantic_tree.json`, `keyboard_script.json`, `frame_granted.ppm`, `frame_revoked.ppm`, `frame_granted.png`, `frame_revoked.png`, and `fixture_manifest.json`.
- [`PIN_STATUS.json`](PIN_STATUS.json) — Pinned upstream Rune revision metadata, ADR-0004 vendoring measurements, and offline reproduction instructions.
- [`PLATFORM_BINDINGS.md`](PLATFORM_BINDINGS.md) & [`platform_bindings.json`](platform_bindings.json) — Empirical target dependency & symbol audit and `PORT` (`runtime/auxos`) / `SURFACE` (`ui/platform`) binding enumeration.
- [`tests/contract.rs`](tests/contract.rs) — Positive, negative, clean-run determinism, and dependency/hygiene audit tests.

## Offline Verification Commands

### Warm-Cache Host

```sh
# Format, strict clippy, and all 10 positive/negative/determinism/audit tests
cargo fmt --manifest-path ui/host/Cargo.toml --check
cargo clippy --offline --locked --manifest-path ui/host/Cargo.toml --target-dir /tmp/auxos-rune-target --all-targets -- -D warnings
cargo test --offline --locked --manifest-path ui/host/Cargo.toml --target-dir /tmp/auxos-rune-target

# Export two clean runs to isolated temp directories and verify byte-for-byte identity
cargo run --offline --locked --manifest-path ui/host/Cargo.toml --target-dir /tmp/auxos-rune-target --bin export_fixture -- --out /tmp/auxos-rune-run1
cargo run --offline --locked --manifest-path ui/host/Cargo.toml --target-dir /tmp/auxos-rune-target --bin export_fixture -- --out /tmp/auxos-rune-run2
diff -rq /tmp/auxos-rune-run1 /tmp/auxos-rune-run2
```

### Clean-Machine Offline Build (ADR-0004 Option B — External Vendor Bundle)

`cargo vendor --offline --locked --manifest-path ui/host/Cargo.toml` produces **64 crates / 10,443 files / 155.02 MiB raw (`177 MiB` on APFS disk; `37 MiB` `.tar.gz`)** — exceeding ADR-0004's 50 MiB in-repo ceiling (top crates: `rune` 70M, `web-sys` 15M, `rune-runtime` 13M, `rune-gpu` 8.5M, `rune-text` 7.4M, `rune-render` 7.0M, `libc` 5.7M, `rune-el` 5.2M, `rune-text-fonts` 4.6M, `rune-image` 4.1M). Per ADR-0004's migration trigger, `ui/host/vendor/` is **not** checked into git; clean machines verify offline using an external content-addressed vendor bundle unpacked into `$AUXOS_VENDOR_DIR` with an empty `CARGO_HOME`:

```sh
# 1. Create or unpack the pinned vendor bundle and generated Cargo source config:
cargo vendor --offline --locked --manifest-path ui/host/Cargo.toml "$AUXOS_VENDOR_DIR" > "$AUXOS_VENDOR_DIR/config.toml"

# 2. Verify with a brand-new empty CARGO_HOME (zero reliance on ~/.cargo):
EMPTY_CARGO_HOME="$(mktemp -d)"
CARGO_HOME="$EMPTY_CARGO_HOME" cargo test --offline --locked \
  --manifest-path ui/host/Cargo.toml \
  --config "$AUXOS_VENDOR_DIR/config.toml" \
  --target-dir /tmp/auxos-rune-target
```
