# AuxOS Release 0 — METAL Physical Bring-Up Evidence Verifier (`platform/bringup`)

Roadmap task **METAL** requires bringing serial output, boot measurement, and memory
discovery to the selected physical board and passing when:

> Capture native serial output and reconcile the recorded memory map with firmware.
> Record firmware version and board revision.

This crate implements the deterministic **software bring-up evidence model/verifier**
(`auxos-metal-bringup`, zero external crates, `#![forbid(unsafe_code)]`, strict workspace
lints). It consumes a serial/memory/firmware evidence bundle, validates the boot
measurement/layout and firmware memory regions, reconciles the recorded handoff map with
the firmware map, checks board revision/firmware version fields, rejects mismatched,
overlapping, tampered, or corrupt evidence, and emits a structured report plus an explicit
`physical_evidence=missing` blocker for fixtures.

> **Status: physical METAL qualification is BLOCKED.** No physical x86-64 board/firmware is
> attached to this environment (Apple Silicon host; only the non-qualifying emulated QEMU
> `qemu-q35-reference` target exists). All checked-in fixtures are **synthetic** and report
> `status=pass_fixture ... physical_evidence=missing physical_qualification=blocked`. They
> must never be used to promote `platform/boards` devices or to claim METAL complete.

## Board Identifiers

The verifier recognizes the physical candidate boards selected by `platform/boards`
(matching `platform/boards/boards/*.json` and `platform/boards/registry.json`):

| Board ID | Board | Manufacturer / Model | CPU vendor | Documented serial transports |
| --- | --- | --- | --- | --- |
| `primary-x86_64` | Lenovo ThinkStation P3 Tiny Gen 2 | Lenovo / `ThinkStation P3 Tiny Gen 2` | `GenuineIntel` | `rs232`, `amt_sol` |
| `alternate-x86_64` | Framework Desktop Mainboard (Strix Halo) | Framework / `Framework Desktop Mainboard (Mini-ITX)` | `AuthenticAMD` | `pcie_16550_uart`, `amd_fch_uart`, `ec_uart`, `usb_dbc` |

`qemu-q35-reference` is an `emulated_vm` reference and is explicitly rejected
(`emulated_board_rejected`); unknown board IDs fail as `unsupported_board`.

## Evidence Bundle Format (schema v1)

A bundle is a directory with four UTF-8 files. `#` comments and blank lines are ignored;
fields are strict `key=value` (no unknown/duplicate/empty fields).

### 1. `manifest.txt`

```ini
schema_version=1
# bundle_kind is one of: fixture | physical
bundle_kind=fixture
board_id=primary-x86_64
serial_log_sha256=<64 lowercase hex>
firmware_metadata_sha256=<64 lowercase hex>
firmware_map_sha256=<64 lowercase hex>
```

The three digests bind the raw bytes of `serial.log`, `firmware.txt`, and
`firmware_map.txt`. `.log`/map/metadata digests are recomputed and any mismatch fails as
`manifest_digest_mismatch` (corrupt/tampered evidence).

### 2. `serial.log`

Raw native serial output at `115200 8N1`, using the existing AuxOS BOOT kernel record
format (non-`AUXOS_` lines are ignored; failure records `AUXOS_PANIC`,
`AUXOS_HANDOFF_REJECTED`, and `AUXOS_VM_FAIL` fail as `serial_failure_record`). Required
schema-v1 records:

- `AUXOS_BOOT_RECORD version=1 arch=x86_64 abi=1`
- `AUXOS_MACHINE arch=x86_64 vendor=<cpuid vendor> family=<dec> model=<dec> stepping=<dec> smep=1 smap=1 nx=1`
- `AUXOS_KERNEL_LAYOUT start=... text=... rodata=... data=... bss=... stack_guard=... stack=... end=...`
- `AUXOS_HANDOFF abi=1 flags=... rsdp=... kernel_phys=... fb_base=... fb_size=... fb_w=... fb_h=... fb_stride=... fb_fmt=...`
- `AUXOS_MEASUREMENT kernel_sha256=... kernel_loaded_sha256=... boot_measurement=... mmap_sha256=...`
- `AUXOS_MEMORY_SUMMARY regions=... usable_regions=... total_bytes=... usable_bytes=... acpi_bytes=... reserved_bytes=... kernel_bytes=... fb_bytes=... boot_reclaim_bytes=...`
- `AUXOS_MEMORY_REGION index=<n> base=... len=... kind=<usable|acpi_reclaimable|reserved|kernel_and_modules|framebuffer|bootloader_reclaimable>` (sequential index; one or more)
- `AUXOS_IDT_SELFTEST status=pass bp_hits=1`
- `AUXOS_BOOT_READY status=ok`

Validated invariants include: exact schema fields and no duplicate unique records;
page-aligned, non-empty, ascending, non-overlapping regions; contiguous page-aligned
kernel sections with a one-page stack guard and 64 KiB stack; handoff `kernel_phys`
matching the layout and `kernel_and_modules` coverage; RSDP flag/address consistency;
framebuffer geometry/size consistency; summary counts/bytes matching the region list;
canonical `<QQII` little-endian memory map SHA-256; and recomputation of the handoff
measurement:

```text
SHA-256(
  b"AUXOS-BOOT-MEASUREMENT-V1\0"
  || kernel_sha256_bytes || kernel_loaded_sha256_bytes
  || LE32(abi) || LE32(flags) || LE64(rsdp) || LE64(kernel_base) || LE64(kernel_size)
  || LE64(fb_base) || LE64(fb_size) || LE32(fb_w) || LE32(fb_h)
  || LE32(fb_stride) || LE32(fb_fmt_raw)
  || mmap_sha256_bytes
)
```

### 3. `firmware.txt`

```ini
schema_version=1
board_id=primary-x86_64
board_manufacturer=Lenovo
board_model=ThinkStation P3 Tiny Gen 2
board_revision=<measured revision>
firmware_vendor=<measured vendor>
firmware_version=<measured version>
firmware_build_sha256=<64 lowercase hex>
firmware_memory_digest=<64 lowercase hex canonical digest of firmware_map.txt regions>
# serial_transport must be documented for the board profile
serial_transport=rs232
serial_settings=115200-8N1
```

`board_revision`, `firmware_vendor`, and `firmware_version` must be measured text (2–128
ASCII chars, no `pending`/`tbd`/`todo`/`unknown`/`unverified`/`n/a` placeholders).
`board_manufacturer`/`board_model` must match the selected board profile; the manifest
and firmware `board_id` must agree; the CPUID vendor in `AUXOS_MACHINE` must match the
board profile (`GenuineIntel` primary, `AuthenticAMD` alternate). The canonical firmware
digest is SHA-256 over each region's `<base: u64 LE, len: u64 LE, kind_raw: u32 LE, 0: u32 LE>`.

### 4. `firmware_map.txt`

```ini
schema_version=1
firmware_region base=0x0000000000100000 len=0x0000000001f00000 kind=usable
```

Regions are page-aligned, non-empty, ascending, non-overlapping, with at least one
`usable` region. Overlap/order/alignment failures produce
`overlapping_firmware_regions` / `unsorted_firmware_regions` /
`unaligned_firmware_region`.

### Firmware ↔ Recorded Map Reconciliation

The recorded kernel map must be a compatible coalescing/refinement of the firmware map,
covering the same physical bytes in both directions:

| Recorded kernel kind | Allowed firmware region kind(s) |
| --- | --- |
| `usable` | `usable` |
| `acpi_reclaimable` | `acpi_reclaimable` |
| `reserved` | `reserved` |
| `kernel_and_modules` | `usable` |
| `framebuffer` | `reserved` |
| `bootloader_reclaimable` | `usable` |

Every kernel region must be fully covered by compatible firmware intervals and every
firmware region must be fully covered by compatible recorded regions; otherwise the
report fails with `memory_map_mismatch`.

## Structured Report & Error Codes

The CLI and library emit a deterministic report in key=value text or JSON:

- Text: `METAL_REPORT status=... schema=1 bundle_kind=... board_id=... board_revision=... firmware_version=... ... physical_evidence=missing physical_qualification=blocked blockers=physical_evidence=missing`
  followed by `METAL_ERROR code=... detail="..."` lines on failure.
- JSON: fixed-order pretty JSON with `schema_version`, `status`, `bundle_kind`,
  board/firmware fields, memory counts/bytes, recomputed digests, `physical_evidence`,
  `physical_qualification`, `blockers`, and `errors`.

Fixture bundles pass deterministic checks as `status=pass_fixture`,
`physical_evidence=missing`, `physical_qualification=blocked`. A self-declared
`bundle_kind=physical` bundle that passes is reported as `status=validated_physical_bundle`,
`physical_evidence=declared_unverified`, `physical_qualification=independent_review_required` with
blocker `independent_physical_review_required`; the verifier still never marks METAL
complete or authenticates physical provenance by itself.

Representative error codes: `missing_file`, `io_error`, `evidence_too_large`,
`malformed_evidence`, `invalid_utf8`, `unsupported_schema`, `unknown_field`,
`duplicate_field`, `missing_field`, `invalid_bundle_kind`, `emulated_board_rejected`,
`unsupported_board`, `invalid_sha256`, `manifest_digest_mismatch`, `board_id_mismatch`,
`board_identity_mismatch`, `board_cpu_mismatch`, `placeholder_field`,
`invalid_board_revision`, `invalid_firmware_identity`, `invalid_firmware_version`,
`unsupported_serial_transport`, `invalid_serial_settings`,
`firmware_memory_digest_mismatch`, `serial_missing_record`, `serial_duplicate_record`,
`serial_malformed_line`, `serial_record_fields`, `serial_failure_record`,
`serial_boot_record_invalid`, `serial_machine_invalid`, `invalid_kernel_layout`,
`kernel_layout_mismatch`, `invalid_handoff`, `invalid_framebuffer`,
`invalid_memory_region`, `overlapping_memory_regions`,
`unsorted_memory_regions`, `unaligned_memory_region`, `region_overflow`,
`memory_summary_mismatch`, `mmap_sha256_mismatch`, `boot_measurement_mismatch`,
`idt_selftest_failed`, `boot_not_ready`, `invalid_firmware_region`,
`overlapping_firmware_regions`, `unsorted_firmware_regions`,
`unaligned_firmware_region`, `memory_map_mismatch`.

## Fixtures

- `fixtures/primary-x86_64/` — synthetic bundle for the primary Lenovo profile.
- `fixtures/alternate-x86_64/` — synthetic bundle for the alternate Framework profile.

Fixtures use `FIXTURE-*` board revision/firmware values and a synthetic 2 GiB fixture
memory layout. They are test vectors only: they are not measurements from either board
and contain no real firmware/serial evidence.

## Verification Commands

Requires the pinned Rust stable toolchain. The crate declares its own `[workspace]` so it
builds standalone without modifying the shared root `Cargo.toml`; no external crates are
used. From the repository root:

```sh
cargo fmt --manifest-path platform/bringup/Cargo.toml -- --check
cargo clippy --manifest-path platform/bringup/Cargo.toml --all-targets --offline --locked -- -D warnings
cargo test --manifest-path platform/bringup/Cargo.toml --offline --locked -- --nocapture

# Verify a bundle (text or JSON)
cargo run --manifest-path platform/bringup/Cargo.toml --offline --locked -- \
  verify platform/bringup/fixtures/primary-x86_64
cargo run --manifest-path platform/bringup/Cargo.toml --offline --locked -- \
  verify platform/bringup/fixtures/primary-x86_64 --format json
```

The contract tests print a deterministic drill summary:

```text
METAL_DRILL status=pass_fixture valid_fixtures=2 boot_measurement_verified=2 memory_map_reconciled=2 firmware_identity_verified=2 physical_evidence=missing physical_qualification=blocked
```

Tests cover both board fixtures, report determinism, boot measurement mismatch, kernel
layout mismatch, firmware reconciliation mismatch, overlapping recorded and firmware
regions, corrupt serial bytes/manifest digest mismatch, malformed manifest, emulated board
rejection, placeholder board revision/firmware version, board identity/CPU mismatch,
firmware map digest mismatch, honest physical-declared review blocking, and CLI exit/output
behavior.

## Exact Physical Blockers (Acceptance Not Claimed)

1. **No physical board/firmware attached**: Development runs on an Apple Silicon host.
   `qemu-q35-reference` is an `emulated_vm` and cannot provide native physical serial
   output or qualify hardware. Native serial capture at `115200 8N1` from a physical
   RS-232/AMT SOL (primary) or PCIe 16550/FCH UART (alternate) is unavailable.
2. **No genuine firmware/board probe data**: Real `board_revision`, `firmware_version`,
   `firmware_build_sha256`, firmware image/capsule hash, UEFI memory map, and
   firmware memory map regions for the selected physical board are not captured. The
   checked-in `FIXTURE-*` values and synthetic memory map are not hardware facts and must
   not be copied into `platform/boards/boards/*.json` or `platform/boards/evidence/`.
3. **Physical bring-up prerequisites unverified**: Primary SKU confirmation (no discrete
   NVIDIA GPU, rear RS-232 punch-out FRU installed, AMT SOL/VT-d enabled, Intel VMD
   disabled, pure UEFI/no CSM), alternate test-bench PCIe 16550 UART installation, and
   verified ACPI `SPCR`/`DMAR`/`IVRS`/`FADT` tables have not been observed on hardware.
4. **Independent verification not performed**: Per AuxOS rules, implementation and
   evaluation are separate. No `passed` entry for METAL has been added to
   `planning/state.json`; this crate must not mark METAL complete and fixtures cannot
   satisfy the G0 physical serial evidence gate.

## Physical Collection Procedure (When Hardware Is Attached)

1. **Prepare the selected physical board** using the matching
   `platform/boards/boards/<board>.json` profile and its `firmware.required_uefi_settings`
   (primary: VT-d + Interrupt Remapping enabled, Intel VMD disabled, rear RS-232 and
   AMT SOL enabled, no discrete NVIDIA GPU, pure UEFI/CSM disabled, Fast Boot disabled;
   alternate: AMD-Vi/DMA protection/Interrupt Remapping enabled, USB4 PCIe tunneling
   disabled, pure x86-64 UEFI, PCIe 16550 UART installed in the test bench/slot).
2. **Capture native serial output**: cold boot the production UEFI loader and kernel on
   the physical board, record the physical serial port/AMT SOL/PCIe UART at `115200 8N1`
   verbatim into `serial.log` (no synthetic lines, no host-injected `AUXOS_*` records).
   Confirm it contains the required records above and no panic/rejection records.
3. **Capture firmware memory map**: from the board's UEFI/firmware memory-map source,
   record every firmware region verbatim into `firmware_map.txt` (`schema_version=1`,
   `firmware_region base=0x... len=0x... kind=...`), page-aligned and sorted. Preserve the
   raw capture; do not hand-edit regions after capture.
4. **Record firmware/board identity**: capture the board revision, firmware vendor and
   version string, firmware build/capsule SHA-256, and canonical firmware memory digest
   into `firmware.txt`; select a documented `serial_transport` for the board and keep
   `serial_settings=115200-8N1`. Never use placeholder values.
5. **Seal the bundle**: write `manifest.txt` with `bundle_kind=physical`, the matching
   `board_id`, and lowercase SHA-256 hashes of the raw `serial.log`, `firmware.txt`, and
   `firmware_map.txt` bytes. Store the immutable capture outside source directories in the
   designated evidence location; do not mutate sealed files.
6. **Run the verifier**: `cargo run --manifest-path platform/bringup/Cargo.toml --
   verify <bundle-dir> --format json`. A structurally valid physical bundle reports
   `status=validated_physical_bundle`, `physical_evidence=declared_unverified`, and
   `physical_qualification=independent_review_required`; this is still not METAL
   completion.
7. **Independent review**: on a clean revision, an independent reviewer inspects raw
   serial/firmware capture provenance, confirms the values were actually measured from the
   named board and firmware, re-runs the verifier, and only then records evidence in the
   ledger/matrix per `AGENTS.md` and `planning/START-HERE.md`. Any serial, revision, or
   memory-map reconciliation failure on `primary-x86_64` triggers the
   `platform/boards/SELECTION.md` §8 fallback evaluation.

## Removal Plan for Temporary Scaffolding

This crate is Release 0 bring-up scaffolding and remains a contract oracle, not a
replacement for physical bring-up:

1. Keep the bundle schema/verifier for CI regression checks, but remove the synthetic
   `fixtures/primary-x86_64/` and `fixtures/alternate-x86_64/` once real physical capture
   fixtures (or generated fixtures with explicit test-only paths) replace them; never
   circulate fixture output as physical qualification evidence.
2. Replace the manual `manifest.txt` hash-sealing step with the board capture harness
   (UEFI loader/kernel serial logger and firmware memory-map probe) producing raw evidence,
   hashes, firmware version, and board revision directly; delete this README's manual
   collection instructions when that capture harness ships.
3. Remove the standalone `[workspace]` table and integrate the crate into the root
   workspace (owned by the workspace integrator) when wiring it into the unified
   `build/verify.py` release checks; keep strict lints and zero external crates.
4. After independent physical verification of METAL/G0 and any later qualified
   configurations, retain the reconciliation/integrity checks as a conformance test and
   remove the `bundle_kind=fixture` example commands and the temporary "physical blockers"
   section once the physical evidence pipeline is the sole accepted path.
