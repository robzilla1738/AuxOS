# FLEET Evidence Root

This directory is the default dedicated evidence root for per-configuration
FLEET qualification manifests and raw capture artifacts. It intentionally contains
no qualification evidence in the current checkout because physical second-board
and physical AArch64 hardware are unavailable.

The current drill therefore reports `physical_evidence_missing` for both
configurations, `second_physical=blocked`, and `aarch64_serial=blocked`. Do not
create placeholder or emulated manifests here and present them as physical
evidence.

## Expected Layout

```
evidence/
  config-1-x86_64-primary/
    evidence.json          # schema: schema/evidence-record.schema.json, origin=physical
    board-probe.txt
    firmware-probe.txt
    memory-map.txt
    serial-boot-log.txt
    boot-trace.txt
  config-2-aarch64-physical/
    evidence.json          # future physical AArch64 capture, origin=physical
    board-probe.txt
    firmware-probe.txt
    memory-map.txt
    serial-boot-log.txt
    boot-trace.txt
```

Every artifact path in a manifest is relative to this evidence root, must stay
inside it without `..` traversal, must exist and be non-empty, and must match its
declared lowercase 64-character SHA-256. Section hash fields
(`board.probe_sha256`, `firmware.probe_sha256`, `memory.map_sha256`,
`serial.boot_log_sha256`, `boot.trace_sha256`) must match the corresponding
artifact digest.

Any emulated record (QEMU/software simulation) must use `origin: emulated` and a
non-null `emulation` object with `label` containing `emulated`,
`qualifies_physical: false`, plus `board.kind: emulated_vm`; it is reported as
`emulated_only` and never qualifies physical hardware. See the top-level
`platform/qualification/README.md` for the complete collection procedure.
