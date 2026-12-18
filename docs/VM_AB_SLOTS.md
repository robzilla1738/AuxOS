# AuxOS VM Loader A/B Kernel Slots

Status: **implemented loader-side per-boot A/B slot selection with automatic fallback**
for the x86-64 UEFI VM preview path. This is the first verified slice of A/B
update/recovery; OS-initiated slot switching and `vm_upgrade` state integration are
listed under [Not implemented yet](#not-implemented-yet).

## On-disk format

The ESP (raw GPT image FAT32 partition, or the El Torito FAT16 boot image inside the
ISO) contains under the `\EFI\AUXOS` directory:

- `\EFI\AUXOS\BOOT.CFG` — canonical ASCII boot record, exact 20 bytes:
  ```text
  auxboot v1
  active=a
  ```
  or `active=b`, always with LF line endings and a trailing LF. FAT stores the 8.3
  name as `BOOT.CFG`; the path is commonly written `/EFI/AUXOS/boot.cfg`.
- `\EFI\AUXOS\KERNEL_A.ELF` — slot A kernel ELF.
- `\EFI\AUXOS\KERNEL_B.ELF` — slot B kernel ELF.

Legacy compatibility: if `KERNEL_A.ELF` is missing and `\EFI\AUXOS\KERNEL.ELF`
exists, the loader treats the legacy file as slot A (with missing `BOOT.CFG`
defaulting to active slot A). Old images with only `KERNEL.ELF` continue to boot as
`active=a selected=a fallback=0`.

The loader parses `BOOT.CFG` strictly (maximum 256 bytes, ASCII-only, exact
`auxboot v1` header, one `active=a`/`active=b` line, one trailing LF, no trailing
data). A missing, empty, oversized, non-ASCII, or malformed file is never trusted;
it defaults to active slot A and is reported on COM1:

```text
AUXOS_LOADER_CFG status=ok active=a
AUXOS_LOADER_CFG status=missing active=a
AUXOS_LOADER_CFG status=malformed reason=boot_cfg_bad_header active=a
```

Observed malformed reason codes: `boot_cfg_too_large` (file larger than 256 bytes),
`file_size_invalid` (zero-byte file or non-success file-size lookup), `boot_cfg_not_ascii`
(non-ASCII or invalid UTF-8 bytes), `boot_cfg_bad_header`, `boot_cfg_missing_active`,
`boot_cfg_bad_active`, `boot_cfg_missing_newline`, and `boot_cfg_trailing_data`.
The parser lives in `boot/uefi-loader/src/boot_cfg.rs` (UEFI-independent) with pure
`#[cfg(test)]` table tests; see [Build and verification commands](#build-and-verification-commands).

## Loader selection and fallback behavior

1. Read and validate `\EFI\AUXOS\BOOT.CFG` (default active A on missing/malformed).
2. Try the active slot first, then the other slot:
   - Read the slot kernel file bounded to 32 MiB; validate and parse the ELF64
     `PT_LOAD` segments exactly as before (unchanged W^X/handoff invariants).
   - Allocate fresh `EfiLoaderCode` pages at the parsed physical base, zero them,
     copy segments, and measure the loaded immutable `.text`+`.rodata` bytes. If
     firmware reports success but returns a different physical address than
     `parsed.phys_base`, the wrongly placed pages are freed with `FreePages` before
     the attempt fails and falls back.
   - Prepare the `BootHandoff` memory map buffers and call `ExitBootServices`.
   - If anything fails before a successful `ExitBootServices` (missing file, read or
     boot-file error, ELF validation failure, physical allocation failure, handoff
     buffer allocation failure, `GetMemoryMap` failure, memory-map normalization
     failure, or `ExitBootServices` failure/retry exhaustion), the loader frees the
     kernel pages and handoff buffers it allocated, emits a slot failure record, and
     retries the other slot from freshly allocated pages (reopening the ESP volume if
     needed). No stale loaded segments or handoff buffers are reused.
3. On success, after `ExitBootServices` and immediately before jumping, the loader
   emits one of:
   ```text
   AUXOS_LOADER_SLOT active=a selected=a fallback=0
   AUXOS_LOADER_SLOT active=b selected=b fallback=0
   AUXOS_LOADER_SLOT active=a selected=b fallback=1
   AUXOS_LOADER_SLOT active=b selected=a fallback=1
   ```
   Failed attempts emit:
   ```text
   AUXOS_LOADER_SLOT_FAIL slot=a reason=elf_bad_magic
   AUXOS_LOADER_SLOT_FAIL slot=b reason=file_open_failed
   ```
   The loader waits for COM1 transmitter-empty (LSR bit 6) before jumping so loader
   serial records deterministically precede kernel output on COM1.
4. If both slots fail, the loader emits both `AUXOS_LOADER_SLOT_FAIL` records and:
   ```text
   AUXOS_LOADER_ERROR reason=both_slots_failed
   ```
   then exits through QEMU `isa-debug-exit` (`0x14`, host exit 41) rather than
   hanging or booting stale bytes.

The `BootHandoff` ABI and measurement formula are unchanged. `kernel_sha256` is the
SHA-256 of the selected slot's raw ELF bytes and `kernel_loaded_sha256` is the
SHA-256 of the selected kernel's loaded immutable `.text`+`.rodata`.

### Fallback semantics and limits

- Fallback is **per boot**. The loader is read-only with respect to the ESP: it does
  not rewrite `BOOT.CFG` on fallback. If active slot B is broken and the loader boots
  slot A with `fallback=1`, the next boot will try B again and fall back again unless
  an OS/firmware update tool changes `BOOT.CFG`.
- Falling back does not decrement a trial budget, mark a slot good/bad, enforce an
  anti-downgrade floor, or interact with `runtime/auxos/src/vm_upgrade.rs`. Those
  remain future work.
- No secure boot/signature verification of slot metadata exists; ELF structure,
  bounds, overlap, entry-point, and measurement checks are the current validation.

## Image packager (`build/vm_image.py`)

New CLI options (existing callers using only `--loader`/`--kernel` are unchanged):

- `--kernel-b PATH` — slot B kernel ELF; defaults to the same bytes as `--kernel`.
- `--boot-slot a|b` — active slot written to `BOOT.CFG`; default `a`.

`build/vm_image.py` writes `KERNEL_A.ELF`, `KERNEL_B.ELF`, and `BOOT.CFG` into the
raw ESP FAT32 filesystem and the ISO El Torito FAT16 boot image; the ISO9660
inspection directory also lists `/EFI/AUXOS/BOOT.CFG;1`, `KERNEL_A.ELF;1`, and
`KERNEL_B.ELF;1`. The packager treats kernel bytes as opaque (it does not parse ELF;
the loader validates ELF at boot), which lets the drill package deliberately invalid
slot images. Missing input files and invalid boot-slot values are rejected.

The report keeps `schema=auxos.vm_image.report.v1` and all existing fields; it adds
top-level `slot_a_sha256`, `slot_b_sha256`, `boot_slot`, and `boot_cfg_sha256`.

Python API:

```python
raw = vm_image.build_raw(loader, kernel_a, auxfs_files=..., kernel_b=kernel_b, boot_slot="b")
iso = vm_image.build_iso(loader, kernel_a, kernel_b=kernel_b, boot_slot="b")
```

## VM drill (`verify/vm_preview/ab_drill.py`)

`ab_drill.py` takes `--image` (raw GPT disk or ISO), extracts `BOOTX64.EFI` and the
slot kernels from the image's boot filesystem, deterministically rebuilds case images
with `build/vm_image.py`, boots each under QEMU/OVMF (`-display none -serial
file:... -monitor none -device isa-debug-exit,iobase=0xf4,iosize=0x04`), and checks
serial markers, ordering, and exit codes. Default accel is TCG; `--kvm` selects KVM.
After `AUXOS_BOOT_READY status=ok`, it waits a bounded 0.8 s settle window (or until
QEMU exits) and collects remaining serial output before terminating so post-ready
forbidden markers are detected.

Extraction falls back to legacy `KERNEL.ELF` only when BOTH `KERNEL_A.ELF` and
`KERNEL_B.ELF` are absent. If either slot file is present, both are authoritative;
a missing, truncated, or corrupt slot file propagates an error instead of silently
using the legacy kernel.

Cases (both raw and ISO):

1. `clean_active_a` — `BOOT.CFG active=a` → `AUXOS_LOADER_CFG status=ok active=a`,
   `AUXOS_LOADER_SLOT active=a selected=a fallback=0`, kernel boot ready.
2. `clean_active_b` — `active=b` → `active=b selected=b fallback=0`, boot ready.
3. `fallback_missing_a` — `KERNEL_A.ELF` absent, `active=a` →
   `AUXOS_LOADER_SLOT_FAIL slot=a reason=file_open_failed`,
   `active=a selected=b fallback=1`, boot ready.
4. `fallback_invalid_a` — `KERNEL_A.ELF` invalid ELF, `active=a` →
   `AUXOS_LOADER_SLOT_FAIL slot=a reason=elf_bad_magic`,
   `active=a selected=b fallback=1`, boot ready.
5. `fallback_missing_b` — `KERNEL_B.ELF` absent, `active=b` →
   `slot=b reason=file_open_failed`, `active=b selected=a fallback=1`, boot ready.
6. `malformed_boot_cfg` — malformed `BOOT.CFG` with valid slots →
   `AUXOS_LOADER_CFG status=malformed reason=boot_cfg_bad_header active=a`,
   `active=a selected=a fallback=0`, boot ready.
7. `legacy_no_boot_cfg` — no `BOOT.CFG`/A/B files, only legacy `KERNEL.ELF` →
   `AUXOS_LOADER_CFG status=missing active=a`,
   `active=a selected=a fallback=0`, boot ready.
8. `both_slots_invalid` — both slot kernels invalid → two
   `AUXOS_LOADER_SLOT_FAIL ... reason=elf_bad_magic` records,
   `AUXOS_LOADER_ERROR reason=both_slots_failed`, QEMU exit 41, no boot ready.

For success cases, the drill also requires no forbidden panic/handoff/VM failure
markers and that `AUXOS_LOADER_SLOT` precedes `AUXOS_BOOT_RECORD` and
`AUXOS_BOOT_READY status=ok`.

Outputs: per-case `OUT_DIR/<case>/serial.log` and a JSON report at
`OUT_DIR/report.json` (or `--report PATH`) with schema
`auxos.vm_ab_drill.report.v1`, per-case expected/observed markers, serial hashes,
exit codes, summary counts, and documented limitations. CLI:

```sh
python3 -B verify/vm_preview/ab_drill.py \
  --image /tmp/ab-agent/test.img \
  --out-dir /tmp/ab-agent/drill-raw \
  --report /tmp/ab-agent/drill-raw/report.json \
  --timeout 60

python3 -B verify/vm_preview/ab_drill.py \
  --image /tmp/ab-agent/test.iso \
  --out-dir /tmp/ab-agent/drill-iso \
  --report /tmp/ab-agent/drill-iso/report.json \
  --timeout 60
```

## Build and verification commands

```sh
export PATH="/private/var/folders/98/j36zgdnd0h507whjl16gxl780000gp/T/opencode/auxos-rust-bin:$HOME/.rustup/toolchains/1.99.1-aarch64-apple-darwin/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin"

# Loader (x86_64 UEFI) + strict clippy (production and malformed-handoff feature)
( cd boot && cargo +stable build -p auxos-uefi-loader \
  --target x86_64-unknown-uefi --release --offline --locked \
  --target-dir /tmp/ab-agent/target )
( cd boot && cargo +stable clippy -p auxos-uefi-loader \
  --target x86_64-unknown-uefi --offline --locked \
  --target-dir /tmp/ab-agent/clippy -- -D warnings )
( cd boot && cargo +stable clippy -p auxos-uefi-loader \
  --features test-malformed-handoff --target x86_64-unknown-uefi \
  --offline --locked --target-dir /tmp/ab-agent/clippy -- -D warnings )

# Deterministic packager tests (15 tests)
python3 -B build/tests/test_vm_image.py

# Boot-record parser tests (UEFI-independent module; 8 tests)
rustc --edition 2024 --test boot/uefi-loader/src/boot_cfg.rs \
  -o /tmp/ab-agent/boot_cfg_tests && /tmp/ab-agent/boot_cfg_tests

# Package raw + ISO with captured kernel/desktop ELF, then run both drills
python3 -B build/vm_image.py \
  --loader /tmp/ab-agent/loader.efi \
  --kernel /tmp/ab-agent/kernel.elf \
  --raw /tmp/ab-agent/test.img --iso /tmp/ab-agent/test.iso \
  --report /tmp/ab-agent/report.json \
  --auxfs-file desktop.elf=/tmp/ab-agent/desktop.elf
python3 -B verify/vm_preview/ab_drill.py --image /tmp/ab-agent/test.img \
  --out-dir /tmp/ab-agent/drill-raw --timeout 60
python3 -B verify/vm_preview/ab_drill.py --image /tmp/ab-agent/test.iso \
  --out-dir /tmp/ab-agent/drill-iso --timeout 60
```

`cargo +stable test -p auxos-uefi-loader --target x86_64-unknown-uefi` is not usable
as a unit-test harness because the crate's custom `#[panic_handler]` collides with
the test harness `std` (`duplicate lang item panic_impl`), which is why the parser is
isolated in `boot/uefi-loader/src/boot_cfg.rs` and tested directly with `rustc --test`.

Observed in this workspace (macOS host, Python 3.15, QEMU TCG/OVMF emulation 11.1.4,
pinned EDK2 firmware digests in `build/pins.lock.json`, kernel snapshot
`AUXOS_BOOT_READY status=ok`):

- `test_vm_image.py`: 15 tests passed.
- `boot_cfg.rs` standalone Rust parser tests: 8 tests passed.
- `ab_drill.py` raw: 8/8 cases passed; ISO: 8/8 cases passed.
- Loader clippy with and without `test-malformed-handoff`: clean under `-D warnings`.

## Not implemented yet

- OS-initiated slot switching (`BOOT.CFG` updates from the running OS), `mark_good` /
  `mark_failed`, trial-boot budget counters, persistent fallback state, and recovery
  mode flags.
- Integration with `runtime/auxos/src/vm_upgrade.rs` (`BootState`, `SlotMeta`,
  anti-downgrade `min_version`, recovery reasons) and AuxFS/A/B update staging.
- Signed/authenticated boot metadata (UEFI Secure Boot / measured boot), rollback
  protection, and atomic power-fail-safe `BOOT.CFG` updates.
- Physical hardware verification; all evidence here is QEMU/OVMF emulated x86-64 and
  makes no `METAL`/`G0`/`G1` claim.
