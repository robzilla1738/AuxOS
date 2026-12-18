#!/usr/bin/env python3
"""Deterministic artifact manifests and unsigned artifact comparison for COMPILER.

Artifacts are hashed with SHA-256 and classified by container format. Mach-O binaries
are parsed to reject ``LC_CODE_SIGNATURE`` and detect ``LC_UUID``; PE/COFF/UEFI images
are parsed for the Authenticode security directory; ELF images are recorded as unsigned
because ELF has no standard embedded code-signature convention. Arbitrary data files are
marked ``not_applicable``. Directory comparison fails closed on missing, extra, or
byte-mismatched files, signed executable artifacts, or Mach-O UUID load commands.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import struct
from typing import Any, Mapping

SCHEMA_VERSION = 1
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

MACHO_LC_UUID = 0x1B
MACHO_LC_CODE_SIGNATURE = 0x1D
MACHO_MAGICS = {
    b"\xcf\xfa\xed\xfe": (True, "little"),
    b"\xfe\xed\xfa\xcf": (True, "big"),
    b"\xce\xfa\xed\xfe": (False, "little"),
    b"\xfe\xed\xfa\xce": (False, "big"),
}
FAT_MAGICS = {
    b"\xca\xfe\xba\xbe": "big",
    b"\xbe\xba\xfe\xca": "little",
}


class ArtifactError(Exception):
    """Raised when an artifact or comparison violates the unsigned artifact contract."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(payload: Any) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )


def _require_mapping(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ArtifactError(f"{label} must be a JSON object")
    return value


def _require_str(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise ArtifactError(f"{label} must be a non-empty string")
    return value


def _require_sha(value: Any, label: str) -> str:
    text = _require_str(value, label)
    if not HEX64_RE.match(text):
        raise ArtifactError(f"{label} must be a lowercase SHA-256 digest")
    return text


def _parse_macho_slice(data: bytes, *, label: str) -> dict[str, Any]:
    if len(data) < 4:
        raise ArtifactError(f"truncated Mach-O magic in {label}")
    magic = data[:4]
    if magic not in MACHO_MAGICS:
        raise ArtifactError(f"not a Mach-O slice in {label}")
    is64, endian = MACHO_MAGICS[magic]
    header_size = 32 if is64 else 28
    if len(data) < header_size:
        raise ArtifactError(f"truncated Mach-O header in {label}")
    prefix = "<" if endian == "little" else ">"
    ncmds = struct.unpack_from(f"{prefix}I", data, 16)[0]
    sizeofcmds = struct.unpack_from(f"{prefix}I", data, 20)[0]
    if header_size + sizeofcmds > len(data):
        raise ArtifactError(f"Mach-O load commands extend past end of file in {label}")
    pos = header_size
    limit = header_size + sizeofcmds
    has_signature = False
    has_uuid = False
    for _ in range(ncmds):
        if pos + 8 > limit:
            raise ArtifactError(f"truncated Mach-O load command in {label}")
        cmd, cmdsize = struct.unpack_from(f"{prefix}II", data, pos)
        if cmdsize < 8 or pos + cmdsize > limit:
            raise ArtifactError(f"invalid Mach-O load command size in {label}")
        if cmd == MACHO_LC_CODE_SIGNATURE:
            has_signature = True
        elif cmd == MACHO_LC_UUID:
            has_uuid = True
        pos += cmdsize
    if pos != limit:
        raise ArtifactError(f"Mach-O sizeofcmds does not match load commands in {label}")
    return {
        "format": "macho",
        "bits": 64 if is64 else 32,
        "endian": endian,
        "code_signature": "lc_code_signature" if has_signature else "none",
        "signed": has_signature,
        "has_uuid": has_uuid,
    }


def _parse_macho_fat(data: bytes, *, label: str) -> dict[str, Any]:
    endian = FAT_MAGICS[data[:4]]
    prefix = "<" if endian == "little" else ">"
    if len(data) < 8:
        raise ArtifactError(f"truncated Mach-O fat header in {label}")
    arch_count = struct.unpack_from(f"{prefix}I", data, 4)[0]
    if arch_count == 0 or arch_count > 64:
        raise ArtifactError(f"invalid Mach-O fat architecture count in {label}: {arch_count}")
    pos = 8
    slices: list[dict[str, Any]] = []
    for index in range(arch_count):
        if pos + 20 > len(data):
            raise ArtifactError(f"truncated Mach-O fat arch entry in {label}")
        _cputype, _cpusubtype, offset, size, _align = struct.unpack_from(
            f"{prefix}IIIII", data, pos
        )
        pos += 20
        if offset + size > len(data):
            raise ArtifactError(f"Mach-O fat slice {index} extends past end of file in {label}")
        slices.append(_parse_macho_slice(data[offset : offset + size], label=label))
    return {
        "format": "macho-fat",
        "bits": None,
        "endian": endian,
        "code_signature": (
            "lc_code_signature" if any(item["signed"] for item in slices) else "none"
        ),
        "signed": any(item["signed"] for item in slices),
        "has_uuid": any(bool(item["has_uuid"]) for item in slices),
        "slices": [
            {
                "bits": item["bits"],
                "signed": item["signed"],
                "has_uuid": bool(item["has_uuid"]),
            }
            for item in slices
        ],
    }


def _parse_pe(data: bytes, *, label: str) -> dict[str, Any]:
    if len(data) < 64:
        raise ArtifactError(f"truncated DOS header in {label}")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data):
        raise ArtifactError(f"PE header offset out of bounds in {label}")
    if data[e_lfanew : e_lfanew + 4] != b"PE\0\0":
        raise ArtifactError(f"missing PE signature in {label}")
    coff = e_lfanew + 4
    size_optional = struct.unpack_from("<H", data, coff + 16)[0]
    opt = coff + 20
    if size_optional < 2 or opt + size_optional > len(data):
        raise ArtifactError(f"truncated PE optional header in {label}")
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic == 0x20B:
        bits = 64
        dd_count_off = opt + 108
        dd_start = opt + 112
    elif magic == 0x10B:
        bits = 32
        dd_count_off = opt + 92
        dd_start = opt + 96
    else:
        raise ArtifactError(f"unknown PE optional header magic 0x{magic:x} in {label}")
    opt_end = opt + size_optional
    if dd_count_off + 4 > opt_end or dd_count_off + 4 > len(data):
        raise ArtifactError(f"truncated PE data-directory count in {label}")
    rva_count = struct.unpack_from("<I", data, dd_count_off)[0]
    security_size = 0
    if rva_count > 4:
        security_entry = dd_start + 4 * 8
        if security_entry + 8 > opt_end or security_entry + 8 > len(data):
            raise ArtifactError(f"truncated PE security data directory in {label}")
        security_size = struct.unpack_from("<I", data, security_entry + 4)[0]
    signed = security_size > 0
    return {
        "format": "pe",
        "bits": bits,
        "endian": "little",
        "code_signature": "authenticode" if signed else "none",
        "signed": signed,
        "has_uuid": None,
    }


def classify_artifact(data: bytes, *, label: str = "artifact") -> dict[str, Any]:
    if len(data) >= 4 and data[:4] in MACHO_MAGICS:
        return _parse_macho_slice(data, label=label)
    if len(data) >= 4 and data[:4] in FAT_MAGICS:
        return _parse_macho_fat(data, label=label)
    if len(data) >= 2 and data[:2] == b"MZ":
        if len(data) >= 64:
            e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
            if e_lfanew + 4 <= len(data) and data[e_lfanew : e_lfanew + 4] == b"PE\0\0":
                return _parse_pe(data, label=label)
        return {
            "format": "raw",
            "bits": None,
            "endian": None,
            "code_signature": "not_applicable",
            "signed": False,
            "has_uuid": None,
        }
    if len(data) >= 4 and data[:4] == b"\x7fELF":
        if len(data) < 6:
            raise ArtifactError(f"truncated ELF header in {label}")
        elf_class, elf_data = data[4], data[5]
        if elf_class not in (1, 2) or elf_data not in (1, 2):
            raise ArtifactError(f"invalid ELF identification bytes in {label}")
        return {
            "format": "elf",
            "bits": 64 if elf_class == 2 else 32,
            "endian": "little" if elf_data == 1 else "big",
            "code_signature": "none",
            "signed": False,
            "has_uuid": None,
        }
    return {
        "format": "raw",
        "bits": None,
        "endian": None,
        "code_signature": "not_applicable",
        "signed": False,
        "has_uuid": None,
    }


def artifact_entry(data: bytes, *, label: str = "artifact") -> dict[str, Any]:
    classification = classify_artifact(data, label=label)
    entry = {
        "size_bytes": len(data),
        "sha256": sha256_bytes(data),
        "format": classification["format"],
        "bits": classification["bits"],
        "endian": classification["endian"],
        "code_signature": classification["code_signature"],
        "signed": classification["signed"],
        "has_uuid": classification["has_uuid"],
    }
    if "slices" in classification:
        entry["slices"] = classification["slices"]
    return entry


def build_artifact_manifest(root: Path) -> dict[str, Any]:
    root = Path(root)
    if not root.is_dir():
        raise ArtifactError(f"artifact directory not found: {root}")
    files: dict[str, dict[str, Any]] = {}
    for path in sorted(root.rglob("*"), key=lambda item: item.relative_to(root).as_posix()):
        relative = path.relative_to(root).as_posix()
        if path.is_symlink():
            raise ArtifactError(f"symlink not allowed in artifact directory: {relative}")
        if path.is_dir():
            continue
        if not path.is_file():
            raise ArtifactError(f"special file not allowed in artifact directory: {relative}")
        try:
            data = path.read_bytes()
        except OSError as exc:
            raise ArtifactError(f"failed to read artifact {relative}: {exc}") from exc
        files[relative] = artifact_entry(data, label=relative)
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "file_count": len(files),
        "total_size_bytes": sum(entry["size_bytes"] for entry in files.values()),
        "files": files,
    }
    manifest["tree_digest"] = sha256_bytes(canonical_json(files))
    return manifest


def validate_artifact_manifest(manifest: Mapping[str, Any], label: str = "artifact manifest") -> None:
    manifest = _require_mapping(manifest, label)
    schema_version = manifest.get("schema_version")
    if (
        isinstance(schema_version, bool)
        or not isinstance(schema_version, int)
        or schema_version != SCHEMA_VERSION
    ):
        raise ArtifactError(f"{label}: unsupported schema_version")
    files = _require_mapping(manifest.get("files"), f"{label}.files")
    file_count = manifest.get("file_count")
    if (
        isinstance(file_count, bool)
        or not isinstance(file_count, int)
        or file_count != len(files)
    ):
        raise ArtifactError(f"{label}: file_count does not match files")
    total = 0
    for relative, entry in files.items():
        _require_str(relative, f"{label}.files key")
        entry_map = _require_mapping(entry, f"{label}.files[{relative}]")
        size = entry_map.get("size_bytes")
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise ArtifactError(f"{label}.files[{relative}].size_bytes invalid")
        total += size
        _require_sha(entry_map.get("sha256"), f"{label}.files[{relative}].sha256")
        _require_str(entry_map.get("format"), f"{label}.files[{relative}].format")
        if not isinstance(entry_map.get("signed"), bool):
            raise ArtifactError(f"{label}.files[{relative}].signed must be boolean")
    total_field = manifest.get("total_size_bytes")
    if (
        isinstance(total_field, bool)
        or not isinstance(total_field, int)
        or total_field != total
    ):
        raise ArtifactError(f"{label}: total_size_bytes does not match files")
    expected_digest = sha256_bytes(canonical_json(files))
    if _require_sha(manifest.get("tree_digest"), f"{label}.tree_digest") != expected_digest:
        raise ArtifactError(f"{label}: tree_digest does not match canonical file map")


def compare_artifact_manifests(
    manifest_a: Mapping[str, Any],
    manifest_b: Mapping[str, Any],
) -> dict[str, Any]:
    validate_artifact_manifest(manifest_a, "left manifest")
    validate_artifact_manifest(manifest_b, "right manifest")
    files_a = manifest_a["files"]
    files_b = manifest_b["files"]
    paths_a = set(files_a)
    paths_b = set(files_b)
    missing_in_a = sorted(paths_b - paths_a)
    missing_in_b = sorted(paths_a - paths_b)
    mismatches: list[dict[str, Any]] = []
    for relative in sorted(paths_a & paths_b):
        entry_a = files_a[relative]
        entry_b = files_b[relative]
        if (
            entry_a.get("size_bytes") != entry_b.get("size_bytes")
            or entry_a.get("sha256") != entry_b.get("sha256")
        ):
            mismatches.append(
                {
                    "path": relative,
                    "a": {
                        "size_bytes": entry_a.get("size_bytes"),
                        "sha256": entry_a.get("sha256"),
                    },
                    "b": {
                        "size_bytes": entry_b.get("size_bytes"),
                        "sha256": entry_b.get("sha256"),
                    },
                }
            )
    union_files: dict[str, dict[str, Any]] = {}
    for relative in sorted(paths_a | paths_b):
        union_files[relative] = files_a.get(relative, files_b.get(relative))
    signed_artifacts = sorted(
        relative for relative, entry in union_files.items() if entry.get("signed") is True
    )
    signed_details = sorted(
        (
            {
                "path": relative,
                "format": entry.get("format"),
                "code_signature": entry.get("code_signature"),
            }
            for relative, entry in union_files.items()
            if entry.get("signed") is True
        ),
        key=lambda item: item["path"],
    )
    macho_uuid_artifacts = sorted(
        relative
        for relative, entry in union_files.items()
        if str(entry.get("format", "")).startswith("macho") and entry.get("has_uuid") is True
    )
    byte_identical = not (missing_in_a or missing_in_b or mismatches)
    return {
        "schema_version": SCHEMA_VERSION,
        "byte_identical": byte_identical,
        "tree_digest_equal": manifest_a.get("tree_digest") == manifest_b.get("tree_digest"),
        "file_count_a": manifest_a.get("file_count"),
        "file_count_b": manifest_b.get("file_count"),
        "total_size_bytes_a": manifest_a.get("total_size_bytes"),
        "total_size_bytes_b": manifest_b.get("total_size_bytes"),
        "missing_in_a": missing_in_a,
        "missing_in_b": missing_in_b,
        "mismatches": mismatches,
        "all_unsigned": not signed_artifacts,
        "signed_artifacts": signed_artifacts,
        "signed_details": signed_details,
        "no_macho_uuid": not macho_uuid_artifacts,
        "macho_uuid_artifacts": macho_uuid_artifacts,
    }


def compare_artifact_dirs(dir_a: Path, dir_b: Path) -> dict[str, Any]:
    manifest_a = build_artifact_manifest(Path(dir_a))
    manifest_b = build_artifact_manifest(Path(dir_b))
    report = compare_artifact_manifests(manifest_a, manifest_b)
    direct_identical = True
    for relative in sorted(set(manifest_a["files"]) & set(manifest_b["files"])):
        if (Path(dir_a) / relative).read_bytes() != (Path(dir_b) / relative).read_bytes():
            direct_identical = False
            break
    if report["byte_identical"] and not direct_identical:
        raise ArtifactError("manifest hash collision or inconsistent direct byte comparison")
    report["direct_byte_identical"] = direct_identical
    report["manifest_a"] = manifest_a
    report["manifest_b"] = manifest_b
    return report


def enforce_artifact_contract(
    report: Mapping[str, Any],
    *,
    require_unsigned: bool = True,
    require_no_uuid: bool = True,
) -> None:
    if not isinstance(report, dict):
        raise ArtifactError("artifact comparison report must be an object")
    file_count_a = report.get("file_count_a")
    file_count_b = report.get("file_count_b")
    if (
        isinstance(file_count_a, bool)
        or not isinstance(file_count_a, int)
        or file_count_a <= 0
        or isinstance(file_count_b, bool)
        or not isinstance(file_count_b, int)
        or file_count_b <= 0
    ):
        raise ArtifactError("artifact comparison contains no artifact files to verify")
    if report.get("byte_identical") is not True:
        raise ArtifactError(
            "artifact byte comparison failed: "
            f"missing_in_a={report.get('missing_in_a')}, "
            f"missing_in_b={report.get('missing_in_b')}, "
            f"mismatches={report.get('mismatches')}"
        )
    if (
        "direct_byte_identical" in report
        and report.get("direct_byte_identical") is not True
    ):
        raise ArtifactError("direct artifact byte comparison failed")
    if require_unsigned and report.get("all_unsigned") is not True:
        raise ArtifactError(f"signed artifacts rejected: {report.get('signed_details')}")
    if require_no_uuid and report.get("no_macho_uuid") is not True:
        raise ArtifactError(
            f"Mach-O LC_UUID load commands rejected: {report.get('macho_uuid_artifacts')}"
        )
