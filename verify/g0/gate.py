"""AuxOS Release 0 integration gate G0 report logic and validation helpers.

Pure Python 3.10+ stdlib helpers used by ``run_g0.py`` and its self-tests. This module
contains no build or QEMU execution; it turns observed results into a deterministic
pass/fail/blocked/incomplete matrix and marker line, validates the physical METAL serial
evidence ingestion contract, and never upgrades a partial run to a Gate 0 pass.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from typing import Any

SCHEMA_VERSION = 1
TASK_ID = "G0"
COLD_BOOT_REQUIREMENT = 100
DEFAULT_COLD_BOOTS = 2
DEFAULT_OUT_DIR = Path("target") / "verify-out" / "G0"
DEFAULT_PINS = Path("build") / "pins.lock.json"

PASS = "pass"
FAIL = "fail"
BLOCKED = "blocked"
INCOMPLETE = "incomplete"
VALID_STATUSES = (PASS, FAIL, BLOCKED, INCOMPLETE)

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

MODEL_HISTORIES_REQUIRED = 10_000
MODEL_TRANSITIONS_REQUIRED = 640_000
MODEL_SEED_START_REQUIRED = 1
MODEL_STEPS_PER_HISTORY_REQUIRED = 64
MODEL_CORPUS_DIGEST_REQUIRED = "469e542c9397061a"
MODEL_KERNEL_MODELS = ("auxos-kernel-caps", "auxos-kernel-ipc")

REQUIRED_RUNTIME_CRATES = (
    "rune_text",
    "rune_text_fonts",
    "rune_text_raster",
    "rune_cpu_boot",
    "rune_core",
    "rune_paint",
    "rune_sha",
    "auxos_surface_platform",
)

CHECK_ORDER = (
    "release0_task_contract",
    "release0_block_service",
    "release0_full_suite",
    "surface_grant_demo",
    "cold_vm_boots",
    "model_histories_10000",
    "physical_metal_serial",
    "gate0_evidence_bundle",
)

CHECK_TITLES = {
    "release0_task_contract": "Release 0 TASK verifier rerun",
    "release0_block_service": "Release 0 BLOCK verifier rerun",
    "release0_full_suite": "All Release 0 task verifiers rerun",
    "surface_grant_demo": "Native interactive Rune grant demonstration",
    "cold_vm_boots": "Consecutive cold VM boot determinism",
    "model_histories_10000": "10,000 seeded history model agreement",
    "physical_metal_serial": "Physical METAL serial boot and memory discovery",
    "gate0_evidence_bundle": "Gate 0 published image/recipe/model/seeds/trace bundle",
}

CHECK_REQUIREMENTS = {
    "release0_task_contract": "G0 requires TASK; rerun the Release 0 TASK verifier on the merged image.",
    "release0_block_service": "G0 requires BLOCK; rerun the Release 0 BLOCK verifier on the merged image.",
    "release0_full_suite": "Rerun all Release 0 checks on the merged image.",
    "surface_grant_demo": (
        "Native interactive Rune view driven by keyboard; revoke the document handle and observe "
        "a denial while an unrelated process continues; compare with the host semantic fixture."
    ),
    "cold_vm_boots": (
        f"100 consecutive cold VM boots with deterministic outputs and expected exit codes "
        f"({COLD_BOOT_REQUIREMENT} required)."
    ),
    "model_histories_10000": (
        "Zero disagreements across 10,000 seeded grant histories within published bounds "
        "(CAPS and IPC differential models)."
    ),
    "physical_metal_serial": (
        "Demonstrate serial boot and memory discovery on the selected physical board; record "
        "firmware version and board revision and reconcile the memory map."
    ),
    "gate0_evidence_bundle": (
        "Publish the image, build recipe, model, seeds and boot trace for Gate 0."
    ),
}

GATE0_LIMITS = [
    "Cold VM boots are QEMU-emulated x86_64 boots, not physical hardware.",
    "A boot subset smaller than 100 is reported as incomplete and is never a Gate 0 pass.",
    "Physical METAL serial evidence is blocked until a physical board and canonical evidence exist.",
    "The harness does not modify planning/state.json or claim independent review.",
]


class GateError(Exception):
    """Raised when the gate harness cannot produce a trustworthy report."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def run_command(
    cmd: list[str],
    cwd: Path,
    env: dict[str, str] | None,
    log_path: Path,
    label: str,
    timeout: float | None = None,
) -> dict[str, Any]:
    """Run a real subprocess, capture its output, and write a deterministic log envelope."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    stdout = ""
    stderr = ""
    exit_code: int | None = None
    error: str | None = None
    try:
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        exit_code = proc.returncode
        stdout = proc.stdout
        stderr = proc.stderr
    except subprocess.TimeoutExpired as exc:
        error = f"timeout after {timeout}s"
        stdout = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
    except OSError as exc:
        error = f"{type(exc).__name__}: {exc}"

    body = (
        f"$ {' '.join(cmd)}\n"
        f"label={label}\n"
        f"exit_code={exit_code}\n"
        f"error={error if error is not None else '-'}\n"
        f"--- stdout ---\n{stdout}\n"
        f"--- stderr ---\n{stderr}\n"
    )
    log_path.write_text(body, encoding="utf-8")
    return {
        "command": list(cmd),
        "label": label,
        "exit_code": exit_code,
        "stdout": stdout,
        "stderr": stderr,
        "error": error,
        "log_path": log_path,
        "log_file": log_path.name,
        "log_sha256": sha256_file(log_path),
    }


def filter_dirty_inputs(lines: list[str], exclude_prefixes: tuple[str, ...]) -> list[str]:
    """Drop harness-owned paths from ``git status --porcelain`` lines."""
    filtered = []
    for line in lines:
        if not line.strip():
            continue
        # Porcelain lines are `XY path` or `XY old -> new`; path begins at index 3.
        payload = line[3:] if len(line) > 3 else line
        paths = [part.strip().strip('"') for part in payload.split(" -> ")]
        if any(path.startswith(prefix) for path in paths for prefix in exclude_prefixes):
            continue
        filtered.append(line)
    return filtered


def git_source_state(
    repo_root: Path,
    exclude_prefixes: tuple[str, ...] = ("verify/g0/",),
) -> dict[str, Any]:
    rev = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    if rev.returncode != 0:
        raise GateError(f"git rev-parse HEAD failed: {rev.stderr.strip()}")
    status = subprocess.run(
        ["git", "-C", str(repo_root), "status", "--porcelain", "--untracked-files=all"],
        capture_output=True,
        text=True,
        check=False,
    )
    if status.returncode != 0:
        raise GateError(f"git status failed: {status.stderr.strip()}")
    dirty = filter_dirty_inputs(status.stdout.splitlines(), exclude_prefixes)
    return {
        "revision": rev.stdout.strip(),
        "dirty_inputs": dirty,
        "clean_inputs": not dirty,
    }


def load_json_object(path: Path, context: str) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise GateError(f"{context}: cannot parse JSON {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise GateError(f"{context}: root must be a JSON object")
    return data


def load_pins(pins_path: Path) -> tuple[dict[str, Any], str]:
    pins = load_json_object(pins_path, "pins")
    for key in ("rust_host", "rust_kernel_nightly", "reproducibility"):
        if not isinstance(pins.get(key), dict):
            raise GateError(f"pins manifest missing mapping: {key}")
    return pins, sha256_file(pins_path)


def base_cargo_env(pins: dict[str, Any]) -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["CARGO_TERM_COLOR"] = "never"
    linker = pins.get("darwin_linker", {}).get("cc_binary")
    host = pins.get("rust_host", {}).get("host")
    if isinstance(linker, str) and linker and isinstance(host, str) and host:
        env[f"CARGO_TARGET_{host.upper().replace('-', '_')}_LINKER"] = linker
    return env


def make_row(
    check_id: str,
    status: str,
    detail: str,
    *,
    evidence: dict[str, Any] | None = None,
    counts: dict[str, Any] | None = None,
    title: str | None = None,
    requirement: str | None = None,
) -> dict[str, Any]:
    if check_id not in CHECK_ORDER:
        raise GateError(f"unknown check id: {check_id}")
    if status not in VALID_STATUSES:
        raise GateError(f"invalid status for {check_id}: {status!r}")
    return {
        "id": check_id,
        "title": title if title is not None else CHECK_TITLES[check_id],
        "requirement": requirement if requirement is not None else CHECK_REQUIREMENTS[check_id],
        "status": status,
        "detail": detail,
        "evidence": evidence or {},
        "counts": counts or {},
    }


def build_cold_boots_row(
    *,
    requested: int,
    tested: int,
    passed: int,
    deterministic: bool,
    error: str | None = None,
) -> dict[str, Any]:
    if requested < 1:
        raise GateError("requested cold boots must be >= 1")
    if not (0 <= tested <= requested):
        raise GateError(f"tested cold boots out of range: {tested}/{requested}")
    if not (0 <= passed <= tested):
        raise GateError(f"passed cold boots out of range: {passed}/{tested}")

    counts = {
        "requested": requested,
        "tested": tested,
        "passed": passed,
        "required": COLD_BOOT_REQUIREMENT,
        "deterministic": bool(deterministic),
    }
    if error is not None or passed != tested:
        status = FAIL
        detail = error or f"{passed}/{tested} attempted cold boots passed (requested {requested})"
    elif not deterministic:
        status = FAIL
        detail = "cold boot serial outputs were non-deterministic across consecutive boots"
    elif tested >= COLD_BOOT_REQUIREMENT and passed == tested:
        status = PASS
        detail = (
            f"{passed} consecutive cold QEMU VM boots passed with deterministic outputs and "
            f"expected exit codes ({COLD_BOOT_REQUIREMENT} required)"
        )
    else:
        status = INCOMPLETE
        detail = (
            f"{passed}/{COLD_BOOT_REQUIREMENT} required consecutive cold VM boots passed "
            f"(tested subset of {tested}, requested {requested}); subset does not satisfy Gate 0"
        )
    return make_row("cold_vm_boots", status, detail, counts=counts)


def build_surface_row(ok: bool, detail: str, evidence: dict[str, Any] | None = None) -> dict[str, Any]:
    return make_row(
        "surface_grant_demo",
        PASS if ok else FAIL,
        detail,
        evidence=evidence or {},
    )


def normalize_auxos_trace(lines: list[str]) -> list[str]:
    """Normalize observed AUXOS_* lines for deterministic cold-boot comparison.

    The unrelated SURFACE peer runs concurrently with the grant inspector, so its
    progress records may legally interleave at different points across cold boots
    (the existing SURFACE harness compares non-peer records and the peer status
    sequence separately). Move peer records after all inspector/VM/kernel records
    while preserving each group's observed order.
    """
    peer = [line for line in lines if line.startswith("AUXOS_SURFACE_PEER ")]
    other = [line for line in lines if not line.startswith("AUXOS_SURFACE_PEER ")]
    return other + peer


def validate_surface_evidence(evidence: dict[str, Any]) -> tuple[bool, list[str]]:
    """Check the structured SURFACE native grant demonstration evidence contract."""
    problems: list[str] = []
    if evidence.get("snapshots_matched") != 5:
        problems.append("host semantic snapshots must match 5")
    if evidence.get("steps_matched") != 9:
        problems.append("host keyboard script steps must match 9")
    granted = evidence.get("granted_frame_sha256")
    revoked = evidence.get("revoked_frame_sha256")
    for key, value in (("granted_frame_sha256", granted), ("revoked_frame_sha256", revoked)):
        if not isinstance(value, str) or HEX64_RE.match(value) is None:
            problems.append(f"{key} must be a lowercase sha256")
    if isinstance(granted, str) and granted == revoked:
        problems.append("granted and revoked frame digests must differ")

    def require_text(mapping_name: str, expected: dict[str, str]) -> None:
        mapping = evidence.get(mapping_name)
        if not isinstance(mapping, dict):
            problems.append(f"missing {mapping_name} summary")
            return
        for key, value in expected.items():
            if mapping.get(key) != value:
                problems.append(f"{mapping_name}.{key} must be {value!r}")

    require_text("display", {"status": "pass", "frames": "10"})
    require_text("input", {"status": "pass", "events": "9", "revoke": "1", "hardware": "1"})
    require_text(
        "policy",
        {"status": "pass", "protected_untrusted_overlap": "0", "synthetic_approval": "rejected"},
    )
    require_text(
        "revoke",
        {
            "status": "pass",
            "document_grant": "REVOKED",
            "reads_denied": "1",
            "outcome": "AccessDenied",
            "unrelated_counter_responsive": "1",
        },
    )
    require_text(
        "runtime",
        {
            "status": "pass",
            "unprivileged": "1",
            "host_drawing_service": "0",
            "native_rune_cpu": "1",
        },
    )

    kernel_line = evidence.get("kernel_line")
    if not isinstance(kernel_line, str) or not kernel_line.startswith("AUXOS_SURFACE_KERNEL status=pass "):
        problems.append("missing passing AUXOS_SURFACE_KERNEL summary")
    else:
        for token in ("peer_exit=0", "inspector_exit=0", "frame_leak=0", "preemptions=observed"):
            if token not in kernel_line.split():
                problems.append(f"kernel summary missing {token}")
    peer_after = evidence.get("peer_lines_after_revoke")
    if not isinstance(peer_after, list) or not peer_after:
        problems.append("unrelated peer must continue after document revocation")

    audit = evidence.get("symbol_audit")
    if not isinstance(audit, dict):
        problems.append("missing linked runtime symbol audit")
    else:
        if audit.get("undefined_symbol_count") != 0:
            problems.append("SURFACE ELF must have zero undefined symbols")
        if audit.get("forbidden_host_symbol_matches"):
            problems.append("SURFACE ELF contains forbidden host drawing symbols")
        if audit.get("host_drawing_service_linked") is not False:
            problems.append("SURFACE ELF must not link a host drawing service")
        if not isinstance(audit.get("defined_symbol_count"), int) or audit.get("defined_symbol_count", 0) < 1000:
            problems.append("SURFACE ELF defined symbol count is unexpectedly small")
        crate_counts = audit.get("linked_symbols_by_crate")
        if not isinstance(crate_counts, dict):
            problems.append("missing linked crate symbol counts")
        else:
            for crate in REQUIRED_RUNTIME_CRATES:
                if not isinstance(crate_counts.get(crate), int) or crate_counts.get(crate, 0) <= 0:
                    problems.append(f"SURFACE ELF missing linked Rune crate {crate}")

    host_fixture = evidence.get("host_semantic_fixture")
    if not isinstance(host_fixture, dict):
        problems.append("missing host semantic fixture digests")
    else:
        for key in ("semantic_tree_sha256", "keyboard_script_sha256"):
            value = host_fixture.get(key)
            if not isinstance(value, str) or HEX64_RE.match(value) is None:
                problems.append(f"host fixture {key} must be a lowercase sha256")
    return (not problems), problems


def build_model_row(
    *,
    ok: bool,
    detail: str,
    evidence: dict[str, Any] | None = None,
    errors: list[str] | None = None,
) -> dict[str, Any]:
    errors = errors or []
    counts = {
        "histories_tested": MODEL_HISTORIES_REQUIRED if ok else 0,
        "models_tested": len(MODEL_KERNEL_MODELS) if ok else 0,
        "disagreements": 0 if ok else len(errors),
        "digest": MODEL_CORPUS_DIGEST_REQUIRED if ok else "-",
    }
    return make_row(
        "model_histories_10000",
        PASS if ok else FAIL,
        detail,
        evidence=evidence or {},
        counts=counts,
    )


def parse_model_test_log(stdout: str, stderr: str, expected_test: str) -> tuple[bool, str]:
    combined = f"{stdout}\n{stderr}"
    expected_line = f"test {expected_test} ... ok"
    if "FAILED" in combined:
        return False, f"test output reported FAILED alongside {expected_test}"
    results = re.findall(
        r"test result: (ok|FAILED)\. (\d+) passed; (\d+) failed\b", combined
    )
    if not any(line.strip() == expected_line for line in combined.splitlines()):
        return False, f"expected passing test line missing: {expected_test}"
    if (
        not results
        or any(kind != "ok" or int(failed) != 0 for kind, _, failed in results)
        or sum(int(passed) for _, passed, _ in results) < 1
    ):
        return False, f"test result summary missing successful zero-failure result for {expected_test}"
    return True, f"{expected_test} passed"


def validate_physical_serial_evidence(
    path: Path | None,
    repo_root: Path,
) -> dict[str, Any]:
    """Validate optional physical METAL serial evidence; missing evidence is BLOCKED."""
    bringup_present = (repo_root / "platform" / "bringup").is_dir()
    if path is None:
        return {
            "status": BLOCKED,
            "reason": "missing_physical_serial_evidence",
            "detail": (
                "physical METAL serial evidence missing: no --physical-serial-evidence provided, "
                "no physical board attached, platform/bringup "
                f"{'present' if bringup_present else 'absent'}"
            ),
            "evidence": {
                "provided": False,
                "platform_bringup_present": bringup_present,
                "physical_board_attached": False,
            },
            "counts": {"cases_total": 1, "cases_passed": 0, "cases_blocked": 1},
        }

    resolved = path.expanduser()
    evidence: dict[str, Any] = {
        "provided": True,
        "source_file": path.name,
        "platform_bringup_present": bringup_present,
    }

    def fail(reason: str, detail: str) -> dict[str, Any]:
        return {
            "status": FAIL,
            "reason": reason,
            "detail": f"invalid physical METAL serial evidence: {detail}",
            "evidence": evidence,
            "counts": {"cases_total": 1, "cases_passed": 0, "cases_blocked": 0},
        }

    if not resolved.is_file():
        return fail("evidence_file_missing", f"file not found: {path}")
    try:
        data = json.loads(resolved.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return fail("evidence_json_invalid", str(exc))
    if not isinstance(data, dict):
        return fail("evidence_root_not_object", "root must be a JSON object")
    if data.get("task") != "METAL":
        return fail("wrong_task", f"expected task=METAL, got {data.get('task')!r}")
    if str(data.get("status", "")).lower() not in ("pass", "passed"):
        return fail("not_passed", f"expected status pass/passed, got {data.get('status')!r}")
    environment = data.get("environment")
    if not isinstance(environment, str) or not environment.strip():
        return fail("missing_environment", "environment must identify the physical board")
    lowered = environment.lower()
    if any(token in lowered for token in ("qemu", "emulat", "simulat", "virtual")):
        return fail("emulated_not_physical", f"environment is not physical: {environment!r}")
    board_revision = data.get("board_revision")
    if not isinstance(board_revision, str) or not board_revision.strip():
        return fail("missing_board_revision", "board_revision must be a non-empty string")
    firmware_version = data.get("firmware_version")
    if not isinstance(firmware_version, str) or not firmware_version.strip():
        return fail("missing_firmware_version", "firmware_version must be a non-empty string")
    if data.get("memory_map_reconciled") is not True:
        return fail("memory_map_not_reconciled", "memory_map_reconciled must be true")

    serial_bytes: bytes | None = None
    if "serial_output" in data:
        serial_output = data.get("serial_output")
        if not isinstance(serial_output, str) or not serial_output.strip():
            return fail("missing_serial_output", "serial_output must be a non-empty string")
        serial_bytes = serial_output.encode("utf-8")
    elif "serial_output_path" in data:
        serial_path_field = data.get("serial_output_path")
        if not isinstance(serial_path_field, str) or not serial_path_field.strip():
            return fail("missing_serial_output", "serial_output_path must be a non-empty string")
        serial_base = resolved.parent.resolve()
        serial_path = Path(serial_path_field)
        if serial_path.is_absolute() or ".." in serial_path.parts:
            return fail(
                "serial_output_path_unsafe",
                "serial_output_path must be a relative path inside the evidence directory",
            )
        serial_path = (serial_base / serial_path).resolve()
        try:
            serial_path.relative_to(serial_base)
        except ValueError:
            return fail(
                "serial_output_path_unsafe",
                "serial_output_path resolves outside the evidence directory",
            )
        if not serial_path.is_file():
            return fail("serial_output_file_missing", f"file not found: {serial_path_field}")
        try:
            serial_bytes = serial_path.read_bytes()
        except OSError as exc:
            return fail("serial_output_unreadable", str(exc))
        evidence["serial_output_file"] = serial_path.name
        if not serial_bytes.strip():
            return fail("missing_serial_output", "serial log file is empty")
    else:
        return fail("missing_serial_output", "serial_output or serial_output_path is required")

    serial_sha = data.get("serial_sha256")
    if not isinstance(serial_sha, str) or HEX64_RE.match(serial_sha) is None:
        return fail("invalid_serial_sha256", "serial_sha256 must be a lowercase sha256")
    actual_sha = sha256_bytes(serial_bytes)
    if actual_sha != serial_sha:
        return fail("serial_sha256_mismatch", f"expected {serial_sha}, computed {actual_sha}")
    serial_text = serial_bytes.decode("utf-8", errors="replace")
    for marker in ("AUXOS_BOOT_RECORD", "AUXOS_MEMORY_SUMMARY"):
        if not any(line.strip().startswith(marker) for line in serial_text.splitlines()):
            return fail("serial_output_incomplete", f"serial output lacks {marker} record")

    evidence.update(
        {
            "board_revision": board_revision.strip(),
            "firmware_version": firmware_version.strip(),
            "memory_map_reconciled": True,
            "serial_sha256": actual_sha,
            "environment": environment.strip(),
        }
    )
    return {
        "status": PASS,
        "reason": "physical_serial_evidence_validated",
        "detail": (
            "physical METAL serial evidence validated "
            f"(board_revision={evidence['board_revision']}, "
            f"firmware_version={evidence['firmware_version']}, serial_sha256={actual_sha[:16]}...)"
        ),
        "evidence": evidence,
        "counts": {"cases_total": 1, "cases_passed": 1, "cases_blocked": 0},
    }


def build_physical_row(validation: dict[str, Any]) -> dict[str, Any]:
    return make_row(
        "physical_metal_serial",
        validation["status"],
        str(validation.get("detail", "")),
        evidence={
            "reason": validation.get("reason"),
            **dict(validation.get("evidence") or {}),
        },
        counts=dict(validation.get("counts") or {}),
        title="Physical METAL serial boot and memory discovery",
    )


def load_model_bounds(repo_root: Path) -> tuple[str, dict[str, Any]]:
    """Load and validate the published 10,000-history corpus definition and metadata."""
    bounds_path = repo_root / "spec" / "authority" / "fixtures" / "bounds.json"
    bounds = load_json_object(bounds_path, "authority bounds")
    seeded = bounds.get("seeded_verification")
    if not isinstance(seeded, dict):
        raise GateError("bounds.json missing seeded_verification")
    checks = (
        ("seed_count", seeded.get("seed_count"), MODEL_HISTORIES_REQUIRED),
        ("total_histories", seeded.get("total_histories"), MODEL_HISTORIES_REQUIRED),
        ("seed_start", seeded.get("seed_start"), MODEL_SEED_START_REQUIRED),
        ("steps_per_history", seeded.get("steps_per_history"), MODEL_STEPS_PER_HISTORY_REQUIRED),
        ("total_transitions", seeded.get("total_transitions"), MODEL_TRANSITIONS_REQUIRED),
        ("corpus_digest_fnv1a64", seeded.get("corpus_digest_fnv1a64"), MODEL_CORPUS_DIGEST_REQUIRED),
        ("violations", seeded.get("violations"), 0),
    )
    for name, actual, expected in checks:
        if actual != expected:
            raise GateError(
                f"published bounds mismatch for seeded_verification.{name}: "
                f"expected {expected!r}, got {actual!r}"
            )
    metadata = {
        "authority_model": bounds.get("model_version"),
        "authority_model_schema_version": bounds.get("schema_version"),
        "seed_start": seeded["seed_start"],
        "seed_count": seeded["seed_count"],
        "steps_per_history": seeded["steps_per_history"],
        "total_transitions": seeded["total_transitions"],
        "corpus_digest_fnv1a64": seeded["corpus_digest_fnv1a64"],
        "prng": seeded.get("prng"),
    }
    return sha256_file(bounds_path), metadata


def evaluate_evidence_bundle(
    artifacts: dict[str, Any],
    *,
    boot_trace_files_exist: bool = True,
) -> dict[str, Any]:
    """Check that the report will publish image, build recipe, model, seeds and boot trace."""
    problems: list[str] = []
    image = artifacts.get("image") if isinstance(artifacts.get("image"), dict) else {}
    for key in (
        "prod_loader_sha256",
        "prod_kernel_sha256",
        "prod_kernel_loaded_sha256",
        "surface_user_elf_sha256",
    ):
        if not isinstance(image.get(key), str) or HEX64_RE.match(image.get(key, "")) is None:
            problems.append(f"image.{key} missing or invalid")

    recipe = artifacts.get("build_recipe") if isinstance(artifacts.get("build_recipe"), dict) else {}
    if not isinstance(recipe.get("pins_sha256"), str) or HEX64_RE.match(recipe.get("pins_sha256", "")) is None:
        problems.append("build_recipe.pins_sha256 missing or invalid")
    if not isinstance(recipe.get("commands"), list) or not recipe.get("commands"):
        problems.append("build_recipe.commands must be a non-empty list")
    if not isinstance(recipe.get("rune_tree_sha256"), str) or HEX64_RE.match(recipe.get("rune_tree_sha256", "")) is None:
        problems.append("build_recipe.rune_tree_sha256 missing or invalid")

    model = artifacts.get("model") if isinstance(artifacts.get("model"), dict) else {}
    if not isinstance(model.get("authority_model"), str) or not model.get("authority_model"):
        problems.append("model.authority_model missing")
    if model.get("corpus_digest_fnv1a64") != MODEL_CORPUS_DIGEST_REQUIRED:
        problems.append("model.corpus_digest_fnv1a64 mismatch")

    seeds = artifacts.get("seeds") if isinstance(artifacts.get("seeds"), dict) else {}
    if seeds.get("seed_count") != MODEL_HISTORIES_REQUIRED:
        problems.append("seeds.seed_count must be 10000")
    if seeds.get("seed_start") != MODEL_SEED_START_REQUIRED:
        problems.append("seeds.seed_start must be 1")
    if seeds.get("steps_per_history") != MODEL_STEPS_PER_HISTORY_REQUIRED:
        problems.append("seeds.steps_per_history must be 64")

    host_fixture = (
        artifacts.get("host_fixture") if isinstance(artifacts.get("host_fixture"), dict) else {}
    )
    for key in ("semantic_tree_sha256", "keyboard_script_sha256"):
        value = host_fixture.get(key)
        if not isinstance(value, str) or HEX64_RE.match(value) is None:
            problems.append(f"host_fixture.{key} missing or invalid")

    trace = artifacts.get("boot_trace") if isinstance(artifacts.get("boot_trace"), dict) else {}
    if not isinstance(trace.get("first_boot_sha256"), str) or HEX64_RE.match(trace.get("first_boot_sha256", "")) is None:
        problems.append("boot_trace.first_boot_sha256 missing or invalid")
    trace_files = trace.get("trace_files")
    if not isinstance(trace_files, list) or not trace_files:
        problems.append("boot_trace.trace_files must be a non-empty list")
    else:
        for trace_file in trace_files:
            if (
                not isinstance(trace_file, str)
                or not trace_file.strip()
                or Path(trace_file).is_absolute()
                or ".." in Path(trace_file).parts
            ):
                problems.append("boot_trace.trace_files contains an unsafe path")
                break
    if not boot_trace_files_exist:
        problems.append("boot_trace files missing from output directory")

    return make_row(
        "gate0_evidence_bundle",
        PASS if not problems else FAIL,
        (
            "image, build recipe, model, seeds, host fixture and boot trace are published in report.json"
            if not problems
            else "; ".join(problems)
        ),
        evidence={
            "problems": problems,
            "trace_file_count": len(trace.get("trace_files", []))
            if isinstance(trace.get("trace_files"), list)
            else 0,
        },
    )


def assemble_gate_report(
    checks: dict[str, dict[str, Any]],
    *,
    boot_counts: dict[str, Any],
    model_counts: dict[str, Any],
    command: list[str],
    revision: str,
    dirty_inputs: list[str],
    environment: str,
    artifacts: dict[str, Any] | None = None,
    logs: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Assemble the deterministic gate report and marker from individual check rows."""
    rows: list[dict[str, Any]] = []
    for check_id in CHECK_ORDER:
        row = checks.get(check_id)
        if not isinstance(row, dict):
            row = make_row(check_id, FAIL, "missing check result from gate runner")
        row = dict(row)
        if row.get("id") != check_id:
            raise GateError(f"check id mismatch: expected {check_id}, got {row.get('id')!r}")
        if row.get("status") not in VALID_STATUSES:
            raise GateError(f"invalid status for {check_id}: {row.get('status')!r}")
        rows.append(row)

    row_by_id = {row["id"]: row for row in rows}
    cb = row_by_id["cold_vm_boots"]
    if cb["status"] == PASS:
        if not (
            int(boot_counts.get("requested", 0)) >= COLD_BOOT_REQUIREMENT
            and int(boot_counts.get("tested", -1)) == int(boot_counts.get("requested", -2))
            and int(boot_counts.get("passed", -1)) == int(boot_counts.get("tested", -2))
            and boot_counts.get("deterministic") is True
        ):
            raise GateError("refusing to claim cold_vm_boots pass without 100 tested deterministic boots")
    summary = {status: 0 for status in VALID_STATUSES}
    for row in rows:
        summary[row["status"]] += 1

    if summary[FAIL]:
        overall = FAIL
    elif summary[BLOCKED] or summary[INCOMPLETE]:
        overall = INCOMPLETE
    else:
        overall = PASS

    model_row = row_by_id["model_histories_10000"]
    if overall == PASS and model_row["status"] == PASS:
        if not (
            model_counts.get("histories_tested") == MODEL_HISTORIES_REQUIRED
            and model_counts.get("models_tested") == len(MODEL_KERNEL_MODELS)
            and model_counts.get("disagreements") == 0
            and model_counts.get("digest") == MODEL_CORPUS_DIGEST_REQUIRED
        ):
            raise GateError(
                "refusing to claim model_histories_10000 pass without the published "
                "10,000-history zero-disagreement model agreement"
            )

    physical_status = row_by_id["physical_metal_serial"]["status"]
    if physical_status not in (PASS, FAIL, BLOCKED):
        physical_status = FAIL

    histories_tested = model_counts.get("histories_tested", 0)
    disagreements = model_counts.get("disagreements", 0)
    digest = model_counts.get("digest", "-")
    if row_by_id["model_histories_10000"]["status"] != PASS:
        histories_tested = 0
        digest = "-"

    marker = " ".join(
        [
            "G0_DRILL",
            f"status={overall}",
            f"physical_serial={physical_status}",
            f"cold_boots_tested={int(boot_counts.get('tested', 0))}",
            f"cold_boots_passed={int(boot_counts.get('passed', 0))}",
            f"cold_boots_required={COLD_BOOT_REQUIREMENT}",
            f"deterministic_boots={1 if boot_counts.get('deterministic') else 0}",
            f"surface_grant_demo={row_by_id['surface_grant_demo']['status']}",
            f"model_histories_10000={row_by_id['model_histories_10000']['status']}",
            f"histories_tested={int(histories_tested)}",
            f"histories_disagreements={int(disagreements)}",
            f"histories_digest={digest}",
            f"release0_full_suite={row_by_id['release0_full_suite']['status']}",
            f"matrix_pass={summary[PASS]}",
            f"matrix_fail={summary[FAIL]}",
            f"matrix_blocked={summary[BLOCKED]}",
            f"matrix_incomplete={summary[INCOMPLETE]}",
        ]
    )

    blockers = [
        {"id": row["id"], "status": row["status"], "detail": row["detail"]}
        for row in rows
        if row["status"] in (BLOCKED, INCOMPLETE)
    ]
    failures = [
        {"id": row["id"], "status": row["status"], "detail": row["detail"]}
        for row in rows
        if row["status"] == FAIL
    ]

    report = {
        "schema_version": SCHEMA_VERSION,
        "task": TASK_ID,
        "status": overall,
        "gate_open": overall != PASS,
        "exit_code": exit_code_for_status(overall),
        "marker": marker,
        "environment": environment,
        "revision": revision,
        "clean_inputs": not dirty_inputs,
        "dirty_inputs": dirty_inputs,
        "command": command,
        "summary": summary,
        "cold_boots": dict(boot_counts),
        "physical_serial": physical_status,
        "matrix": rows,
        "blockers": blockers,
        "failures": failures,
        "artifacts": artifacts or {},
        "logs": logs or [],
        "limits": list(GATE0_LIMITS),
    }
    return report


def exit_code_for_status(status: str) -> int:
    if status == PASS:
        return 0
    if status == INCOMPLETE:
        return 2
    return 1


def write_report(out_dir: Path, report: dict[str, Any]) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "report.json"
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def matrix_lines(report: dict[str, Any]) -> list[str]:
    lines = []
    for row in report.get("matrix", []):
        lines.append(f"G0_MATRIX {row['id']}={row['status']} {row['detail']}")
    return lines
