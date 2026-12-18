"""Positive and negative tests for the FLEET qualification matrix and drill."""

from __future__ import annotations

from contextlib import redirect_stdout
import copy
from hashlib import sha256
import io
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

TESTS_DIR = Path(__file__).resolve().parent
QUAL_DIR = TESTS_DIR.parent
REPO_ROOT = QUAL_DIR.parents[1]
sys.path.insert(0, str(QUAL_DIR))

import portable_board  # noqa: E402
import qualification  # noqa: E402

MATRIX_PATH = QUAL_DIR / "matrix.json"
INTERFACE_PATH = QUAL_DIR / "interfaces" / "portable_board_interface.json"
AARCH64_BOARD_ID = "aarch64-reference-test"
AARCH64_BOARD_SOURCE = f"platform/boards/boards/{AARCH64_BOARD_ID}.json"
AARCH64_MANUFACTURER = "TestFixtureSilicon"
AARCH64_MODEL = "AArch64 Reference Board test fixture"


def _hex(label: str) -> str:
    return sha256(f"auxos-fleet-fixture:{label}".encode("utf-8")).hexdigest()


def _write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _write_artifact(evidence_root: Path, rel_path: str, content: str) -> str:
    path = evidence_root / rel_path
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = content.encode("utf-8")
    path.write_bytes(raw)
    return sha256(raw).hexdigest()


def _write_manifest(evidence_root: Path, config_id: str, record: dict) -> Path:
    path = evidence_root / config_id / "evidence.json"
    _write_json(path, record)
    return path


def _make_evidence(
    evidence_root: Path,
    config_id: str,
    *,
    architecture: str,
    profile: str,
    board: dict,
    firmware: dict,
    memory: dict,
    serial: dict,
    boot: dict,
    origin: str = "physical",
    emulation: dict | None = None,
) -> dict:
    artifact_contents = {
        role: f"auxos-fleet-fixture:{config_id}:{role}:deterministic\n"
        for role in portable_board.REQUIRED_ARTIFACTS
    }
    artifacts = {}
    hashes = {}
    for role in portable_board.REQUIRED_ARTIFACTS:
        rel_path = f"{config_id}/{role}.txt"
        hashes[role] = _write_artifact(evidence_root, rel_path, artifact_contents[role])
        artifacts[role] = {"path": rel_path, "sha256": hashes[role]}
    record = {
        "schema_version": 1,
        "config_id": config_id,
        "origin": origin,
        "emulation": emulation,
        "architecture": architecture,
        "interface_profile": profile,
        "board": {**board, "probe_sha256": hashes["board_probe"]},
        "firmware": {**firmware, "probe_sha256": hashes["firmware_probe"]},
        "memory": {**memory, "map_sha256": hashes["memory_map"]},
        "serial": {**serial, "boot_log_sha256": hashes["serial_boot_log"]},
        "boot": {**boot, "trace_sha256": hashes["boot_trace"]},
        "artifacts": artifacts,
    }
    return record


def _x86_evidence(evidence_root: Path) -> dict:
    return _make_evidence(
        evidence_root,
        "config-1-x86_64-primary",
        architecture="x86_64",
        profile="x86_64_uefi_pc_v1",
        board={
            "board_id": "primary-x86_64",
            "kind": "physical_workstation",
            "manufacturer": "Lenovo",
            "model": "ThinkStation P3 Tiny Gen 2",
            "revision": "Rev 1.2",
            "serial_redacted": "SN-REDACTED-FIXTURE-X86",
        },
        firmware={
            "model": "uefi_x86_64",
            "version": "M5GKT20A",
            "build_sha256": _hex("x86-firmware-build"),
            "measured": True,
        },
        memory={
            "map_reconciled": True,
            "total_bytes": 68719476736,
            "page_size_bytes": 4096,
            "region_count": 12,
        },
        serial={
            "transport": "io_16550",
            "base": "0x3f8",
            "baud_rate": 115200,
            "framing": "8N1",
            "captured": True,
            "panic_frames_dropped": 0,
        },
        boot={
            "handoff": "uefi_x86_64_handoff",
            "entry_reached": True,
            "cold_boot_count": 3,
            "serial_reconciled": True,
            "result": "pass",
            "handoff_detail": {
                "exit_mode": "long_mode",
                "uefi_handoff_status": "accepted",
            },
        },
    )


def _aarch64_evidence(evidence_root: Path, **overrides: object) -> dict:
    serial = {
        "transport": "mmio_pl011",
        "base": "0x09000000",
        "baud_rate": 115200,
        "framing": "8N1",
        "captured": True,
        "panic_frames_dropped": 0,
    }
    boot = {
        "handoff": "uefi_aarch64_handoff",
        "entry_reached": True,
        "cold_boot_count": 3,
        "serial_reconciled": True,
        "result": "pass",
        "handoff_detail": {
            "exception_level": "EL2",
            "psci_conduit": "hvc",
            "gic_version": "gicv3",
            "timer_frequency_hz": 62500000,
        },
    }
    firmware = {
        "model": "uefi_aarch64",
        "version": "EDK2-AAVMF-2026.02",
        "build_sha256": _hex("aarch64-firmware-build"),
        "measured": True,
    }
    memory = {
        "map_reconciled": True,
        "total_bytes": 17179869184,
        "page_size_bytes": 4096,
        "region_count": 9,
    }
    board = {
        "board_id": AARCH64_BOARD_ID,
        "kind": "physical_workstation",
        "manufacturer": AARCH64_MANUFACTURER,
        "model": AARCH64_MODEL,
        "revision": "Rev A1",
        "serial_redacted": "SN-REDACTED-FIXTURE-AARCH64",
    }
    origin = str(overrides.pop("origin", "physical"))
    emulation = overrides.pop("emulation", None)
    if origin == "emulated" and emulation is None:
        emulation = {
            "kind": "qemu",
            "label": "emulated_qemu_virt_aarch64_test",
            "qualifies_physical": False,
        }
        board = {
            "board_id": "qemu-virt-aarch64-emulated",
            "kind": "emulated_vm",
            "manufacturer": "QEMU",
            "model": "virt-aarch64-test-emulation",
            "revision": "qemu-10.2.1",
            "serial_redacted": "EMULATED-NO-PHYSICAL-SERIAL",
        }
    return _make_evidence(
        evidence_root,
        "config-2-aarch64-physical",
        architecture=str(overrides.pop("architecture", "aarch64")),
        profile=str(overrides.pop("profile", "aarch64_psci_board_v1")),
        board=board,
        firmware=firmware,
        memory=memory,
        serial=serial,
        boot=boot,
        origin=origin,
        emulation=emulation,
    )


def _make_temp_repo(
    tmp_dir: Path,
    *,
    qualify_primary: bool = True,
    qualify_aarch64: bool = True,
    select_aarch64: bool = True,
) -> dict[str, object]:
    repo_root = tmp_dir / "repo"
    (repo_root / "platform").mkdir(parents=True)
    boards_root = repo_root / "platform" / "boards"
    shutil.copytree(REPO_ROOT / "platform" / "boards", boards_root)

    primary_path = boards_root / "boards" / "primary-x86_64.json"
    primary = json.loads(primary_path.read_text(encoding="utf-8"))
    if qualify_primary:
        primary["qualification_status"] = "qualified_physical"
    _write_json(primary_path, primary)

    aarch64_board = {
        "schema_version": 1,
        "board_id": AARCH64_BOARD_ID,
        "name": "Test-only AArch64 reference board fixture",
        "kind": "physical_workstation",
        "architecture": "aarch64",
        "qualification_status": (
            "qualified_physical" if qualify_aarch64 else "candidate"
        ),
        "board_identity": {
            "manufacturer": AARCH64_MANUFACTURER,
            "model": AARCH64_MODEL,
            "sku_profile": "test fixture only; not a real hardware configuration",
            "board_revision": "pending_physical_probe",
            "serial_number_redacted": "pending_physical_probe",
        },
        "cpu_chipset": {
            "vendor": "TestFixtureSilicon",
            "processor_family": "AArch64 test fixture",
            "processor_model": "fixture-v8",
            "chipset": "fixture-soc",
            "memory_topology": "fixture-memory",
            "cpuid_signature": "pending_physical_probe",
        },
        "firmware": {
            "type": "fixture firmware descriptor",
            "measured_version": "pending_physical_probe",
            "measured_build_sha256": "pending_physical_probe",
        },
        "debug_interfaces": {"primary_serial": "fixture MMIO UART"},
        "iommu": {"architecture": "fixture"},
        "expansion_fallback": {"pcie_slots": "fixture"},
        "peripherals": [],
    }
    _write_json(boards_root / "boards" / f"{AARCH64_BOARD_ID}.json", aarch64_board)

    registry_path = boards_root / "registry.json"
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    registry["alternate_boards"].append(AARCH64_BOARD_ID)
    registry["boards"].append(
        {
            "id": AARCH64_BOARD_ID,
            "role": "alternate",
            "path": f"boards/{AARCH64_BOARD_ID}.json",
        }
    )
    _write_json(registry_path, registry)

    matrix = json.loads(MATRIX_PATH.read_text(encoding="utf-8"))
    if select_aarch64:
        second = matrix["configurations"][1]
        second["board_id"] = AARCH64_BOARD_ID
        second["board_source"] = AARCH64_BOARD_SOURCE
    matrix_path = repo_root / "matrix.json"
    _write_json(matrix_path, matrix)
    evidence_root = repo_root / "evidence"
    evidence_root.mkdir(parents=True, exist_ok=True)
    return {
        "repo_root": repo_root,
        "matrix_path": matrix_path,
        "evidence_root": evidence_root,
    }


class PortableInterfaceTests(unittest.TestCase):
    def test_repo_interface_declares_x86_64_and_aarch64_portable_bindings(self) -> None:
        interface, errors = portable_board.load_interface(INTERFACE_PATH)
        self.assertEqual(errors, [])
        self.assertIsNotNone(interface)
        assert interface is not None
        self.assertEqual(interface.interface_id, "auxos-portable-board-interface-v1")
        self.assertEqual(
            set(interface.evidence_sections),
            {"architecture", "board", "firmware", "memory", "serial", "boot"},
        )
        summary = interface.summary()
        aarch64 = summary["architectures"]["aarch64"]
        x86_64 = summary["architectures"]["x86_64"]
        self.assertEqual(aarch64["profile_id"], "aarch64_psci_board_v1")
        self.assertFalse(aarch64["port_io_serial_available"])
        self.assertEqual(
            aarch64["forbidden_serial_transports"], ["io_16550", "amt_sol"]
        )
        self.assertEqual(
            sorted(aarch64["serial_transports"]), ["mmio_16550", "mmio_pl011"]
        )
        self.assertEqual(aarch64["memory_page_size_bytes"], [4096, 16384, 65536])
        for handoff in aarch64["boot_handoff_requirements"].values():
            self.assertEqual(
                sorted(handoff["enum_fields"]),
                ["exception_level", "gic_version", "psci_conduit"],
            )
            self.assertEqual(handoff["positive_int_fields"], ["timer_frequency_hz"])
        self.assertTrue(x86_64["port_io_serial_available"])
        self.assertIn("io_16550", x86_64["serial_transports"])
        self.assertIn("uefi_x86_64_handoff", x86_64["boot_handoffs"])

    def test_interface_rejects_missing_aarch64_profile_and_unsafe_aarch64_binding(
        self,
    ) -> None:
        base = json.loads(INTERFACE_PATH.read_text(encoding="utf-8"))
        cases = [
            (
                "missing_aarch64",
                lambda data: data["architectures"].pop("aarch64"),
                "exactly",
            ),
            (
                "aarch64_port_io",
                lambda data: data["architectures"]["aarch64"]["serial_transports"][
                    "mmio_pl011"
                ].update({"base_kind": "io_port"}),
                "MMIO-only",
            ),
            (
                "aarch64_missing_forbidden_io",
                lambda data: data["architectures"]["aarch64"][
                    "forbidden_serial_transports"
                ].remove("io_16550"),
                "forbidden_serial_transports",
            ),
            (
                "aarch64_missing_timer",
                lambda data: data["architectures"]["aarch64"]["boot_handoffs"][
                    "uefi_aarch64_handoff"
                ].update({"positive_int_fields": []}),
                "timer_frequency_hz",
            ),
            (
                "bad_page_size",
                lambda data: data["architectures"]["aarch64"].update(
                    {"memory_page_size_bytes": [3000]}
                ),
                "powers of two",
            ),
            (
                "loose_mmio_base_pattern",
                lambda data: data["architectures"]["aarch64"][
                    "serial_transports"
                ]["mmio_pl011"].update({"base_pattern": ".*"}),
                "base_pattern",
            ),
            (
                "loose_mmio_base_width",
                lambda data: data["architectures"]["aarch64"][
                    "serial_transports"
                ]["mmio_16550"].update({"base_pattern": "^0x[0-9a-f]{1,16}$"}),
                "base_pattern",
            ),
            (
                "aarch64_handoff_domain_widened",
                lambda data: data["architectures"]["aarch64"]["boot_handoffs"][
                    "uefi_aarch64_handoff"
                ]["enum_fields"].update({"exception_level": ["EL1", "EL2", "EL3"]}),
                "exception_level",
            ),
            (
                "x86_handoff_fields_missing",
                lambda data: data["architectures"]["x86_64"]["boot_handoffs"][
                    "uefi_x86_64_handoff"
                ].update({"enum_fields": {"uefi_handoff_status": ["accepted"]}}),
                "exit_mode",
            ),
            (
                "x86_pl011_not_forbidden",
                lambda data: (
                    data["architectures"]["x86_64"].update(
                        {"forbidden_serial_transports": []}
                    ),
                ),
                "mmio_pl011",
            ),
            (
                "wrong_baud",
                lambda data: data["common"].update({"serial_baud_rate": 9600}),
                "115200",
            ),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            for name, mutate, expected in cases:
                with self.subTest(case=name):
                    data = copy.deepcopy(base)
                    mutate(data)
                    path = tmp_dir / f"{name}.json"
                    _write_json(path, data)
                    interface, errors = portable_board.load_interface(path)
                    self.assertIsNone(interface)
                    self.assertTrue(errors)
                    self.assertIn(expected, "\n".join(errors))


class DefaultMatrixAndReportTests(unittest.TestCase):
    def test_default_matrix_uses_boards_candidate_data_and_reports_blockers(
        self,
    ) -> None:
        report = qualification.run_fleet_drill()
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["failures"], 0)
        self.assertEqual(report["errors"], [])
        self.assertEqual(report["matrix_id"], "auxos-fleet-qualification-matrix-v1")
        self.assertEqual(report["first_configuration_id"], "config-1-x86_64-primary")
        self.assertEqual(report["second_configuration_id"], "config-2-aarch64-physical")
        self.assertEqual(
            [config["role"] for config in report["configurations"]],
            ["first", "second"],
        )
        first, second = report["configurations"]
        self.assertEqual(first["architecture"], "x86_64")
        self.assertEqual(first["board"]["board_id"], "primary-x86_64")
        self.assertEqual(
            first["board"]["candidate"]["qualification_status"], "candidate"
        )
        self.assertEqual(
            first["board"]["candidate"]["device_status_counts"], {"candidate": 9}
        )
        self.assertEqual(second["architecture"], "aarch64")
        self.assertIsNone(second["board"]["board_id"])
        self.assertIsNone(second["board"]["candidate"])
        self.assertEqual(second["board"]["physical_candidates_for_architecture"], [])
        for config in report["configurations"]:
            self.assertEqual(config["result"], "blocked")
            self.assertFalse(config["evidence_present"])
            self.assertIsNone(config["evidence_summary"])
            self.assertEqual(
                set(config["evidence_fields"]),
                {"architecture", "board", "firmware", "memory", "serial", "boot"},
            )
            self.assertTrue(
                all(
                    value == "missing_evidence"
                    for value in config["evidence_fields"].values()
                )
            )
            self.assertEqual(config["errors"], [])
        first_codes = {b["code"] for b in first["blockers"]}
        second_codes = {b["code"] for b in second["blockers"]}
        self.assertIn("physical_evidence_missing", first_codes)
        self.assertIn("board_candidate_not_qualified_physical", first_codes)
        for code in (
            "physical_board_unselected",
            "aarch64_physical_board_candidate_absent",
            "physical_evidence_missing",
            "aarch64_serial_boot_unavailable",
            "second_physical_configuration_unavailable",
        ):
            self.assertIn(code, second_codes)

        physical = report["physical_qualification"]
        self.assertFalse(physical["qualified"])
        self.assertEqual(physical["first_configuration"], "blocked")
        self.assertEqual(physical["second_configuration"], "blocked")
        self.assertEqual(physical["second_physical"], "blocked")
        self.assertEqual(physical["aarch64_serial"], "blocked")

        platform_boards = report["platform_boards"]
        self.assertEqual(platform_boards["primary_board"], "primary-x86_64")
        self.assertIn("alternate-x86_64", platform_boards["alternate_boards"])
        self.assertIn(
            "qemu-q35-reference", platform_boards["emulated_reference_boards"]
        )
        self.assertEqual(platform_boards["physical_aarch64_candidate_ids"], [])
        self.assertEqual(
            [board["board_id"] for board in platform_boards["candidate_boards"]],
            ["alternate-x86_64", "primary-x86_64", "qemu-q35-reference"],
        )
        self.assertEqual(len(report["emulated_references"]), 1)
        emulated = report["emulated_references"][0]
        self.assertEqual(emulated["ref_id"], "qemu-q35-reference")
        self.assertIn("emulated", emulated["label"].lower())
        self.assertFalse(emulated["qualifies_physical"])
        self.assertFalse(emulated["eligible_for_fleet_physical_qualification"])
        self.assertEqual(emulated["qualification"], "emulated_only")
        self.assertFalse(emulated["candidate"]["qualifies_physical"])
        self.assertTrue(report["emulated_paths_labeled"])

        status_line = report["status_line"]
        self.assertTrue(status_line.startswith("FLEET_DRILL status=incomplete "))
        self.assertIn("second_physical=blocked", status_line)
        self.assertIn("aarch64_serial=blocked", status_line)
        self.assertIn("emulated_paths=labeled", status_line)
        self.assertIn("emulated_qualifies_physical=0", status_line)

    def test_default_report_is_deterministic_and_cli_writes_isolated_json(self) -> None:
        first = qualification.run_fleet_drill()
        second = qualification.run_fleet_drill()
        self.assertEqual(
            json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True)
        )
        self.assertNotIn(str(REPO_ROOT), json.dumps(first, sort_keys=True))
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "nested" / "fleet-report.json"
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                code = qualification.main(["--output", str(out_path)])
            self.assertEqual(code, 0)
            lines = stdout.getvalue().strip().splitlines()
            self.assertEqual(len(lines), 4)
            self.assertEqual(
                lines[0],
                "FLEET_CONFIG role=first id=config-1-x86_64-primary "
                "architecture=x86_64 board=primary-x86_64 origin=none "
                "result=blocked serial_boot=blocked",
            )
            self.assertIn(
                "FLEET_CONFIG role=second id=config-2-aarch64-physical", lines[1]
            )
            self.assertIn("FLEET_EMULATED_REF id=qemu-q35-reference", lines[2])
            self.assertIn("label=emulated_only_qemu_q35_x86_64", lines[2])
            self.assertEqual(lines[3], first["status_line"])
            parsed = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed, first)
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                strict_code = qualification.main(["--require-qualified"])
            self.assertEqual(strict_code, 1)
            self.assertIn("FLEET_DRILL status=incomplete", stdout.getvalue())

    def test_matrix_validation_rejects_bad_schema_roles_paths_and_emulated_labels(
        self,
    ) -> None:
        base = json.loads(MATRIX_PATH.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            empty_evidence = tmp_dir / "evidence"
            empty_evidence.mkdir()

            def run_case(name: str, mutate: object, expected: str) -> None:
                data = copy.deepcopy(base)
                assert callable(mutate)
                mutate(data)
                matrix_path = tmp_dir / f"{name}.json"
                _write_json(matrix_path, data)
                report = qualification.run_fleet_drill(
                    matrix_path,
                    repo_root=REPO_ROOT,
                    evidence_root=empty_evidence,
                    interface_path=INTERFACE_PATH,
                )
                self.assertEqual(report["status"], "fail", name)
                self.assertTrue(report["failures"] > 0, name)
                self.assertIn(expected, "\n".join(report["errors"]), name)
                self.assertTrue(
                    report["status_line"].startswith("FLEET_DRILL status=fail "),
                    name,
                )
                self.assertEqual(
                    report["physical_qualification"]["second_physical"], "blocked"
                )
                self.assertEqual(
                    report["physical_qualification"]["aarch64_serial"], "blocked"
                )

            run_case(
                "schema_version_bool",
                lambda d: d.update({"schema_version": True}),
                "schema_version must be 1",
            )
            run_case(
                "task_id",
                lambda d: d.update({"task_id": "NOT_FLEET"}),
                "task_id must be 'FLEET'",
            )
            run_case(
                "unknown_field",
                lambda d: d.update({"extra": "field"}),
                "unknown top-level field 'extra'",
            )
            run_case(
                "interface_mismatch",
                lambda d: d.update({"interface_id": "other-interface"}),
                "does not match loaded interface",
            )
            run_case(
                "duplicate_role",
                lambda d: d["configurations"][1].update({"role": "first"}),
                "exactly one 'first' and one 'second'",
            )
            run_case(
                "second_arch_x86",
                lambda d: d["configurations"][1].update(
                    {"architecture": "x86_64", "interface_profile": "x86_64_uefi_pc_v1"}
                ),
                "second configuration must target aarch64",
            )
            run_case(
                "first_arch_aarch64",
                lambda d: d["configurations"][0].update(
                    {
                        "architecture": "aarch64",
                        "interface_profile": "aarch64_psci_board_v1",
                    }
                ),
                "first configuration must target x86_64",
            )
            run_case(
                "missing_manifest",
                lambda d: d["configurations"][0].pop("evidence_manifest"),
                "missing required field 'evidence_manifest'",
            )
            run_case(
                "manifest_traversal",
                lambda d: d["configurations"][0].update(
                    {"evidence_manifest": "../escape.json"}
                ),
                "without '..' traversal",
            )
            run_case(
                "unregistered_board",
                lambda d: d["configurations"][0].update(
                    {
                        "board_id": "phantom-board",
                        "board_source": "platform/boards/boards/alternate-x86_64.json",
                    }
                ),
                "board_id 'phantom-board' is not registered",
            )
            run_case(
                "missing_board_source",
                lambda d: d["configurations"][0].update(
                    {"board_source": "platform/boards/boards/phantom.json"}
                ),
                "does not exist",
            )
            run_case(
                "board_path_escape",
                lambda d: d["configurations"][0].update(
                    {"board_source": "platform/boards/../boards/primary-x86_64.json"}
                ),
                "without '..' traversal",
            )
            run_case(
                "board_registry_outside_platform_boards",
                lambda d: d.update({"board_registry": "build/pins.lock.json"}),
                "must resolve under platform/boards",
            )
            run_case(
                "emulated_missing_coverage",
                lambda d: d.update({"emulated_references": []}),
                "must be listed and labeled in emulated_references",
            )
            run_case(
                "emulated_unlabeled",
                lambda d: d["emulated_references"][0].update({"label": "qemu_q35"}),
                "label must explicitly contain 'emulated'",
            )
            run_case(
                "emulated_claims_physical",
                lambda d: d["emulated_references"][0].update(
                    {"qualifies_physical": True}
                ),
                "qualifies_physical must be false",
            )
            run_case(
                "emulated_eligible",
                lambda d: d["emulated_references"][0].update(
                    {"eligible_for_fleet_physical_qualification": True}
                ),
                "eligible_for_fleet_physical_qualification must be false",
            )
            run_case(
                "emulated_origin",
                lambda d: d["emulated_references"][0].update({"origin": "physical"}),
                "origin must be 'emulated'",
            )
            run_case(
                "emulated_board_source",
                lambda d: d["emulated_references"][0].update(
                    {"board_source": "platform/boards/boards/primary-x86_64.json"}
                ),
                "does not match registered path",
            )

    def test_cli_returns_nonzero_on_invalid_matrix(self) -> None:
        matrix = json.loads(MATRIX_PATH.read_text(encoding="utf-8"))
        matrix["task_id"] = "WRONG"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "matrix.json"
            _write_json(path, matrix)
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                code = qualification.main(
                    [
                        "--matrix",
                        str(path),
                        "--repo-root",
                        str(REPO_ROOT),
                        "--evidence-root",
                        str(Path(tmp) / "evidence"),
                        "--output",
                        str(Path(tmp) / "report.json"),
                    ]
                )
            self.assertEqual(code, 1)
            self.assertIn("FLEET_DRILL status=fail", stdout.getvalue())
            report = json.loads((Path(tmp) / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "fail")
            self.assertIn("task_id must be 'FLEET'", "\n".join(report["errors"]))


class PhysicalEvidenceQualificationTests(unittest.TestCase):
    def test_valid_x86_64_physical_evidence_qualifies_first_configuration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = _make_temp_repo(Path(tmp), select_aarch64=False)
            evidence_root: Path = fixture["evidence_root"]
            _write_manifest(
                evidence_root, "config-1-x86_64-primary", _x86_evidence(evidence_root)
            )
            report = qualification.run_fleet_drill(
                fixture["matrix_path"],
                repo_root=fixture["repo_root"],
                evidence_root=evidence_root,
                interface_path=INTERFACE_PATH,
            )
            self.assertEqual(report["status"], "incomplete")
            self.assertEqual(report["errors"], [])
            first, second = report["configurations"]
            self.assertEqual(first["result"], "qualified_physical")
            self.assertEqual(first["serial_boot"], "qualified")
            self.assertEqual(first["evidence_origin"], "physical")
            self.assertEqual(first["blockers"], [])
            self.assertTrue(
                all(value == "ok" for value in first["evidence_fields"].values())
            )
            summary = first["evidence_summary"]
            assert summary is not None
            self.assertEqual(summary["architecture"], "x86_64")
            self.assertEqual(summary["serial"]["transport"], "io_16550")
            self.assertEqual(summary["serial"]["base"], "0x3f8")
            self.assertEqual(summary["boot"]["handoff"], "uefi_x86_64_handoff")
            self.assertEqual(summary["memory"]["page_size_bytes"], 4096)
            self.assertEqual(second["result"], "blocked")
            physical = report["physical_qualification"]
            self.assertFalse(physical["qualified"])
            self.assertEqual(physical["first_configuration"], "qualified_physical")
            self.assertEqual(physical["second_configuration"], "blocked")
            self.assertEqual(physical["second_physical"], "blocked")
            self.assertEqual(physical["aarch64_serial"], "blocked")
            self.assertIn("first_result=qualified_physical", report["status_line"])
            self.assertIn("second_physical=blocked", report["status_line"])
            self.assertIn("aarch64_serial=blocked", report["status_line"])

    def test_valid_second_physical_configuration_and_aarch64_serial_boot_pass(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = _make_temp_repo(Path(tmp))
            evidence_root: Path = fixture["evidence_root"]
            _write_manifest(
                evidence_root, "config-1-x86_64-primary", _x86_evidence(evidence_root)
            )
            _write_manifest(
                evidence_root,
                "config-2-aarch64-physical",
                _aarch64_evidence(evidence_root),
            )
            report = qualification.run_fleet_drill(
                fixture["matrix_path"],
                repo_root=fixture["repo_root"],
                evidence_root=evidence_root,
                interface_path=INTERFACE_PATH,
            )
            self.assertEqual(report["status"], "pass", report["errors"])
            self.assertEqual(report["errors"], [])
            self.assertEqual(report["failures"], 0)
            first, second = report["configurations"]
            self.assertEqual(first["result"], "qualified_physical")
            self.assertEqual(second["result"], "qualified_physical")
            self.assertEqual(second["serial_boot"], "qualified")
            self.assertEqual(second["architecture"], "aarch64")
            summary = second["evidence_summary"]
            assert summary is not None
            self.assertEqual(summary["serial"]["transport"], "mmio_pl011")
            self.assertEqual(summary["serial"]["base"], "0x09000000")
            self.assertEqual(summary["boot"]["handoff"], "uefi_aarch64_handoff")
            self.assertEqual(
                summary["boot"]["handoff_detail"],
                {
                    "exception_level": "EL2",
                    "psci_conduit": "hvc",
                    "gic_version": "gicv3",
                    "timer_frequency_hz": 62500000,
                },
            )
            self.assertEqual(second["blockers"], [])
            physical = report["physical_qualification"]
            self.assertTrue(physical["qualified"])
            self.assertEqual(physical["first_configuration"], "qualified_physical")
            self.assertEqual(physical["second_configuration"], "qualified_physical")
            self.assertEqual(physical["second_physical"], "qualified")
            self.assertEqual(physical["aarch64_serial"], "qualified")
            self.assertTrue(
                report["status_line"].startswith("FLEET_DRILL status=pass ")
            )
            self.assertIn("first_result=qualified_physical", report["status_line"])
            self.assertIn("second_result=qualified_physical", report["status_line"])
            self.assertIn("second_physical=qualified", report["status_line"])
            self.assertIn("aarch64_serial=qualified", report["status_line"])
            self.assertIn("emulated_qualifies_physical=0", report["status_line"])
            # The test fixture is labeled as data only; the production matrix still lists
            # its emulated reference as non-qualifying.
            self.assertFalse(report["emulated_references"][0]["qualifies_physical"])

    def test_aarch64_device_tree_mmio_16550_handoff_variant_qualifies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = _make_temp_repo(Path(tmp))
            evidence_root: Path = fixture["evidence_root"]
            _write_manifest(
                evidence_root, "config-1-x86_64-primary", _x86_evidence(evidence_root)
            )
            record = _aarch64_evidence(evidence_root)
            record["firmware"]["model"] = "device_tree_aarch64"
            record["serial"]["transport"] = "mmio_16550"
            record["serial"]["base"] = "0x0e000000"
            record["memory"]["page_size_bytes"] = 65536
            record["boot"]["handoff"] = "device_tree_psci_handoff"
            record["boot"]["handoff_detail"] = {
                "exception_level": "EL1",
                "psci_conduit": "smc",
                "gic_version": "gicv2",
                "timer_frequency_hz": 24000000,
            }
            _write_manifest(evidence_root, "config-2-aarch64-physical", record)
            report = qualification.run_fleet_drill(
                fixture["matrix_path"],
                repo_root=fixture["repo_root"],
                evidence_root=evidence_root,
                interface_path=INTERFACE_PATH,
            )
            self.assertEqual(report["status"], "pass", report["errors"])
            second = report["configurations"][1]
            self.assertEqual(second["result"], "qualified_physical")
            summary = second["evidence_summary"]
            assert summary is not None
            self.assertEqual(summary["serial"]["transport"], "mmio_16550")
            self.assertEqual(summary["memory"]["page_size_bytes"], 65536)
            self.assertEqual(summary["boot"]["handoff"], "device_tree_psci_handoff")


class EvidenceRejectionTests(unittest.TestCase):
    def test_aarch64_rejects_port_io_serial_non_mmio_and_invalid_handoff_fields(
        self,
    ) -> None:
        cases = [
            (
                "port_io_serial",
                lambda r: r["serial"].update(
                    {"transport": "io_16550", "base": "0x3f8"}
                ),
                "forbidden on aarch64 profile",
                "serial",
            ),
            (
                "amt_sol_serial",
                lambda r: r["serial"].update({"transport": "amt_sol", "base": "0x3f8"}),
                "forbidden on aarch64 profile",
                "serial",
            ),
            (
                "bad_mmio_base",
                lambda r: r["serial"].update({"base": "0x3f8"}),
                "serial.base",
                "serial",
            ),
            (
                "missing_timer",
                lambda r: r["boot"]["handoff_detail"].pop("timer_frequency_hz"),
                "timer_frequency_hz",
                "boot",
            ),
            (
                "zero_timer",
                lambda r: r["boot"]["handoff_detail"].update({"timer_frequency_hz": 0}),
                "timer_frequency_hz",
                "boot",
            ),
            (
                "bad_exception_level",
                lambda r: r["boot"]["handoff_detail"].update(
                    {"exception_level": "EL3"}
                ),
                "exception_level",
                "boot",
            ),
            (
                "bad_psci_conduit",
                lambda r: r["boot"]["handoff_detail"].update({"psci_conduit": "none"}),
                "psci_conduit",
                "boot",
            ),
            (
                "bad_gic_version",
                lambda r: r["boot"]["handoff_detail"].update({"gic_version": "gicv1"}),
                "gic_version",
                "boot",
            ),
            (
                "unknown_handoff_field",
                lambda r: r["boot"]["handoff_detail"].update(
                    {"exit_mode": "long_mode"}
                ),
                "unknown field 'exit_mode'",
                "boot",
            ),
            (
                "aarch64_page_size",
                lambda r: r["memory"].update({"page_size_bytes": 8192}),
                "memory.page_size_bytes",
                "memory",
            ),
            (
                "x86_firmware_on_aarch64",
                lambda r: r["firmware"].update({"model": "uefi_x86_64"}),
                "firmware.model",
                "firmware",
            ),
            (
                "x86_handoff_on_aarch64",
                lambda r: r["boot"].update({"handoff": "uefi_x86_64_handoff"}),
                "boot.handoff",
                "boot",
            ),
            (
                "wrong_architecture",
                lambda r: r.update({"architecture": "x86_64"}),
                "architecture",
                "architecture",
            ),
        ]
        for name, mutate, expected, section in cases:
            with self.subTest(case=name), tempfile.TemporaryDirectory() as tmp:
                tmp_dir = Path(tmp)
                fixture = _make_temp_repo(tmp_dir)
                evidence_root: Path = fixture["evidence_root"]
                _write_manifest(
                    evidence_root,
                    "config-1-x86_64-primary",
                    _x86_evidence(evidence_root),
                )
                record = _aarch64_evidence(evidence_root)
                mutate(record)
                _write_manifest(evidence_root, "config-2-aarch64-physical", record)
                report = qualification.run_fleet_drill(
                    fixture["matrix_path"],
                    repo_root=fixture["repo_root"],
                    evidence_root=evidence_root,
                    interface_path=INTERFACE_PATH,
                )
                self.assertEqual(report["status"], "fail", name)
                self.assertIn(expected, "\n".join(report["errors"]), name)
                second = report["configurations"][1]
                self.assertEqual(second["result"], "invalid", name)
                self.assertIn(second["evidence_fields"][section], {"ok", "invalid"})
                self.assertEqual(second["evidence_fields"][section], "invalid", name)
                self.assertEqual(
                    report["physical_qualification"]["second_physical"], "blocked"
                )
                self.assertEqual(
                    report["physical_qualification"]["aarch64_serial"], "blocked"
                )

    def test_emulated_evidence_is_labeled_non_qualifying_and_never_claims_physical(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = _make_temp_repo(Path(tmp))
            evidence_root: Path = fixture["evidence_root"]
            record = _aarch64_evidence(evidence_root, origin="emulated")
            _write_manifest(evidence_root, "config-2-aarch64-physical", record)
            report = qualification.run_fleet_drill(
                fixture["matrix_path"],
                repo_root=fixture["repo_root"],
                evidence_root=evidence_root,
                interface_path=INTERFACE_PATH,
            )
            self.assertEqual(report["status"], "incomplete")
            self.assertEqual(report["errors"], [])
            second = report["configurations"][1]
            self.assertEqual(second["result"], "emulated_only")
            self.assertEqual(second["serial_boot"], "emulated_only")
            self.assertEqual(second["evidence_origin"], "emulated")
            self.assertTrue(
                all(value == "ok" for value in second["evidence_fields"].values())
            )
            summary = second["evidence_summary"]
            assert summary is not None
            self.assertEqual(summary["origin"], "emulated")
            blocker_codes = {item["code"] for item in second["blockers"]}
            self.assertIn("emulated_evidence_cannot_qualify_physical", blocker_codes)
            self.assertIn("aarch64_serial_boot_unavailable", blocker_codes)
            self.assertEqual(
                report["physical_qualification"]["second_physical"], "blocked"
            )
            self.assertEqual(
                report["physical_qualification"]["aarch64_serial"], "blocked"
            )
            self.assertFalse(report["physical_qualification"]["qualified"])
            self.assertIn("status=incomplete", report["status_line"])
            self.assertIn("second_physical=blocked", report["status_line"])
            self.assertIn("aarch64_serial=blocked", report["status_line"])
            self.assertIn("emulated_paths=labeled", report["status_line"])

        honesty_cases = [
            (
                "claims_qualifies_physical",
                lambda r: r["emulation"].update({"qualifies_physical": True}),
                "emulation.qualifies_physical must be false",
            ),
            (
                "missing_emulation_metadata",
                lambda r: r.update({"emulation": None}),
                "requires emulation metadata",
            ),
            (
                "unlabeled_emulation",
                lambda r: r["emulation"].update({"label": "qemu_virt"}),
                "label must explicitly contain 'emulated'",
            ),
            (
                "physical_with_emulation",
                lambda r: r.update({"origin": "physical"}),
                "physical evidence must have emulation set to null",
            ),
            (
                "emulated_physical_board_kind",
                lambda r: r["board"].update({"kind": "physical_workstation"}),
                "emulated evidence requires board.kind 'emulated_vm'",
            ),
        ]
        for name, mutate, expected in honesty_cases:
            with self.subTest(case=name), tempfile.TemporaryDirectory() as tmp:
                tmp_dir = Path(tmp)
                fixture = _make_temp_repo(tmp_dir)
                evidence_root: Path = fixture["evidence_root"]
                record = _aarch64_evidence(evidence_root, origin="emulated")
                mutate(record)
                if name == "physical_with_emulation":
                    # Keep origin physical but retain the emulation metadata block.
                    record["emulation"] = {
                        "kind": "qemu",
                        "label": "emulated_qemu_virt_aarch64_test",
                        "qualifies_physical": False,
                    }
                _write_manifest(evidence_root, "config-2-aarch64-physical", record)
                report = qualification.run_fleet_drill(
                    fixture["matrix_path"],
                    repo_root=fixture["repo_root"],
                    evidence_root=evidence_root,
                    interface_path=INTERFACE_PATH,
                )
                self.assertEqual(report["status"], "fail", name)
                self.assertIn(expected, "\n".join(report["errors"]), name)
                self.assertEqual(report["configurations"][1]["result"], "invalid", name)
                self.assertEqual(
                    report["physical_qualification"]["second_physical"], "blocked"
                )
                self.assertEqual(
                    report["physical_qualification"]["aarch64_serial"], "blocked"
                )

    def test_evidence_checks_architecture_board_firmware_memory_serial_boot_fields(
        self,
    ) -> None:
        cases = [
            (
                "missing_board_section",
                lambda r: r.pop("board"),
                "missing required section 'board'",
                "board",
            ),
            (
                "missing_board_manufacturer",
                lambda r: r["board"].pop("manufacturer"),
                "missing required field 'board.manufacturer'",
                "board",
            ),
            (
                "placeholder_board_revision",
                lambda r: r["board"].update({"revision": "pending_physical_probe"}),
                "board.revision must be measured",
                "board",
            ),
            (
                "board_identity_mismatch",
                lambda r: r["board"].update({"manufacturer": "WrongVendor"}),
                "does not match platform/boards candidate",
                "board",
            ),
            (
                "missing_firmware_version",
                lambda r: r["firmware"].pop("version"),
                "missing required field 'firmware.version'",
                "firmware",
            ),
            (
                "bad_firmware_sha",
                lambda r: r["firmware"].update({"build_sha256": "A" * 64}),
                "firmware.build_sha256",
                "firmware",
            ),
            (
                "memory_not_reconciled",
                lambda r: r["memory"].update({"map_reconciled": False}),
                "memory.map_reconciled must be true",
                "memory",
            ),
            (
                "memory_float_page_size",
                lambda r: r["memory"].update({"page_size_bytes": 4096.0}),
                "memory.page_size_bytes",
                "memory",
            ),
            (
                "evidence_schema_version_bool",
                lambda r: r.update({"schema_version": True}),
                "schema_version must be 1",
                None,
            ),
            (
                "memory_missing_regions",
                lambda r: r["memory"].pop("region_count"),
                "missing required field 'memory.region_count'",
                "memory",
            ),
            (
                "serial_not_captured",
                lambda r: r["serial"].update({"captured": False}),
                "serial.captured must be true",
                "serial",
            ),
            (
                "serial_bad_baud",
                lambda r: r["serial"].update({"baud_rate": 9600}),
                "serial.baud_rate must be 115200",
                "serial",
            ),
            (
                "serial_bad_framing",
                lambda r: r["serial"].update({"framing": "7E1"}),
                "serial.framing must be '8N1'",
                "serial",
            ),
            (
                "boot_not_reached",
                lambda r: r["boot"].update({"entry_reached": False}),
                "boot.entry_reached must be true",
                "boot",
            ),
            (
                "boot_not_reconciled",
                lambda r: r["boot"].update({"serial_reconciled": False}),
                "boot.serial_reconciled must be true",
                "boot",
            ),
            (
                "boot_result",
                lambda r: r["boot"].update({"result": "fail"}),
                "boot.result must be 'pass'",
                "boot",
            ),
            (
                "unknown_top_field",
                lambda r: r.update({"unexpected": True}),
                "unknown top-level field 'unexpected'",
                None,
            ),
        ]
        for name, mutate, expected, section in cases:
            with self.subTest(case=name), tempfile.TemporaryDirectory() as tmp:
                tmp_dir = Path(tmp)
                fixture = _make_temp_repo(tmp_dir)
                evidence_root: Path = fixture["evidence_root"]
                _write_manifest(
                    evidence_root,
                    "config-1-x86_64-primary",
                    _x86_evidence(evidence_root),
                )
                record = _aarch64_evidence(evidence_root)
                mutate(record)
                _write_manifest(evidence_root, "config-2-aarch64-physical", record)
                report = qualification.run_fleet_drill(
                    fixture["matrix_path"],
                    repo_root=fixture["repo_root"],
                    evidence_root=evidence_root,
                    interface_path=INTERFACE_PATH,
                )
                self.assertEqual(report["status"], "fail", name)
                self.assertIn(expected, "\n".join(report["errors"]), name)
                second = report["configurations"][1]
                self.assertEqual(second["result"], "invalid", name)
                if section is not None:
                    self.assertEqual(
                        second["evidence_fields"][section], "invalid", name
                    )

    def test_evidence_artifacts_are_contained_nonempty_and_hash_verified(self) -> None:
        artifact_cases = [
            (
                "artifact_traversal",
                lambda r: r["artifacts"]["serial_boot_log"].update(
                    {"path": "../escape.txt"}
                ),
                "without '..' traversal",
            ),
            (
                "artifact_absolute",
                lambda r: r["artifacts"]["serial_boot_log"].update(
                    {
                        "path": str(
                            Path("/tmp").resolve() / "auxos-fleet-absolute-artifact.log"
                        )
                    }
                ),
                "safe relative path",
            ),
            (
                "artifact_missing",
                lambda r: r["artifacts"]["memory_map"].update(
                    {"path": "config-2-aarch64-physical/missing.txt"}
                ),
                "does not exist under evidence root",
            ),
            (
                "artifact_hash_mismatch",
                lambda r: r["artifacts"]["boot_trace"].update({"sha256": "b" * 64}),
                "sha256 mismatch",
            ),
            (
                "section_hash_mismatch",
                lambda r: r["memory"].update({"map_sha256": "c" * 64}),
                "does not match artifacts.memory_map.sha256",
            ),
            (
                "unknown_artifact_role",
                lambda r: r["artifacts"].update(
                    {"extra_probe": {"path": "x", "sha256": "d" * 64}}
                ),
                "unknown role 'extra_probe'",
            ),
            (
                "duplicate_artifact_path",
                lambda r: (
                    r["artifacts"]["serial_boot_log"].update(
                        {"path": r["artifacts"]["board_probe"]["path"]}
                    ),
                    r["artifacts"]["serial_boot_log"].update(
                        {"sha256": r["artifacts"]["board_probe"]["sha256"]}
                    ),
                    r["serial"].update(
                        {"boot_log_sha256": r["artifacts"]["board_probe"]["sha256"]}
                    ),
                ),
                "duplicates artifacts.board_probe.path",
            ),
        ]

        for name, mutate, expected in artifact_cases:
            with self.subTest(case=name), tempfile.TemporaryDirectory() as tmp:
                tmp_dir = Path(tmp)
                fixture = _make_temp_repo(tmp_dir)
                evidence_root: Path = fixture["evidence_root"]
                _write_manifest(
                    evidence_root,
                    "config-1-x86_64-primary",
                    _x86_evidence(evidence_root),
                )
                record = _aarch64_evidence(evidence_root)
                mutate(record)
                _write_manifest(evidence_root, "config-2-aarch64-physical", record)
                report = qualification.run_fleet_drill(
                    fixture["matrix_path"],
                    repo_root=fixture["repo_root"],
                    evidence_root=evidence_root,
                    interface_path=INTERFACE_PATH,
                )
                self.assertEqual(report["status"], "fail", name)
                self.assertIn(expected, "\n".join(report["errors"]), name)
                self.assertEqual(report["configurations"][1]["result"], "invalid", name)

        # Mutating artifact bytes after manifest creation is detected.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            fixture = _make_temp_repo(tmp_dir)
            evidence_root: Path = fixture["evidence_root"]
            record = _aarch64_evidence(evidence_root)
            _write_manifest(evidence_root, "config-2-aarch64-physical", record)
            (evidence_root / "config-2-aarch64-physical" / "boot_trace.txt").write_text(
                "tampered\n", encoding="utf-8"
            )
            report = qualification.run_fleet_drill(
                fixture["matrix_path"],
                repo_root=fixture["repo_root"],
                evidence_root=evidence_root,
                interface_path=INTERFACE_PATH,
            )
            self.assertEqual(report["status"], "fail")
            self.assertIn("sha256 mismatch", "\n".join(report["errors"]))

        # Empty artifact files are rejected.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            fixture = _make_temp_repo(tmp_dir)
            evidence_root: Path = fixture["evidence_root"]
            record = _aarch64_evidence(evidence_root)
            empty_rel = "config-2-aarch64-physical/empty-board-probe.txt"
            empty_path = evidence_root / empty_rel
            empty_path.write_bytes(b"")
            record["artifacts"]["board_probe"] = {
                "path": empty_rel,
                "sha256": sha256(b"").hexdigest(),
            }
            record["board"]["probe_sha256"] = sha256(b"").hexdigest()
            _write_manifest(evidence_root, "config-2-aarch64-physical", record)
            report = qualification.run_fleet_drill(
                fixture["matrix_path"],
                repo_root=fixture["repo_root"],
                evidence_root=evidence_root,
                interface_path=INTERFACE_PATH,
            )
            self.assertEqual(report["status"], "fail")
            self.assertIn("must not be empty", "\n".join(report["errors"]))

    def test_manifest_parse_failure_and_qualification_thresholds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            fixture = _make_temp_repo(tmp_dir)
            evidence_root: Path = fixture["evidence_root"]
            manifest = evidence_root / "config-2-aarch64-physical" / "evidence.json"
            manifest.parent.mkdir(parents=True, exist_ok=True)
            manifest.write_text("{not-json", encoding="utf-8")
            report = qualification.run_fleet_drill(
                fixture["matrix_path"],
                repo_root=fixture["repo_root"],
                evidence_root=evidence_root,
                interface_path=INTERFACE_PATH,
            )
            self.assertEqual(report["status"], "fail")
            self.assertIn("invalid JSON", "\n".join(report["errors"]))
            self.assertEqual(report["configurations"][1]["result"], "invalid")

        # Structurally valid physical evidence below cold-boot / zero-drop thresholds
        # remains blocked, not qualified.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            fixture = _make_temp_repo(tmp_dir)
            evidence_root: Path = fixture["evidence_root"]
            _write_manifest(
                evidence_root, "config-1-x86_64-primary", _x86_evidence(evidence_root)
            )
            record = _aarch64_evidence(evidence_root)
            record["boot"]["cold_boot_count"] = 1
            record["serial"]["panic_frames_dropped"] = 1
            _write_manifest(evidence_root, "config-2-aarch64-physical", record)
            report = qualification.run_fleet_drill(
                fixture["matrix_path"],
                repo_root=fixture["repo_root"],
                evidence_root=evidence_root,
                interface_path=INTERFACE_PATH,
            )
            self.assertEqual(report["status"], "incomplete")
            self.assertEqual(report["errors"], [])
            second = report["configurations"][1]
            self.assertEqual(second["result"], "blocked")
            self.assertEqual(second["serial_boot"], "blocked")
            codes = {item["code"] for item in second["blockers"]}
            self.assertIn("insufficient_cold_boots", codes)
            self.assertIn("serial_panic_frames_dropped", codes)
            self.assertEqual(
                report["physical_qualification"]["second_physical"], "blocked"
            )
            self.assertEqual(
                report["physical_qualification"]["aarch64_serial"], "blocked"
            )

    def test_candidate_schema_and_measured_identity_must_match(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            fixture = _make_temp_repo(tmp_dir)
            repo_root: Path = fixture["repo_root"]
            candidate_path = (
                repo_root / "platform" / "boards" / "boards" / f"{AARCH64_BOARD_ID}.json"
            )
            candidate = json.loads(candidate_path.read_text(encoding="utf-8"))
            candidate["board_identity"]["board_revision"] = "Rev A1"
            candidate["board_identity"]["serial_number_redacted"] = (
                "SN-REDACTED-FIXTURE-AARCH64"
            )
            _write_json(candidate_path, candidate)
            evidence_root: Path = fixture["evidence_root"]
            record = _aarch64_evidence(evidence_root)
            record["board"]["revision"] = "Rev B2"
            _write_manifest(evidence_root, "config-2-aarch64-physical", record)
            report = qualification.run_fleet_drill(
                fixture["matrix_path"],
                repo_root=repo_root,
                evidence_root=evidence_root,
                interface_path=INTERFACE_PATH,
            )
            self.assertEqual(report["status"], "fail")
            self.assertIn(
                "does not match platform/boards candidate measured board_revision",
                "\n".join(report["errors"]),
            )

            candidate["schema_version"] = True
            _write_json(candidate_path, candidate)
            broken = qualification.run_fleet_drill(
                fixture["matrix_path"],
                repo_root=repo_root,
                evidence_root=evidence_root,
                interface_path=INTERFACE_PATH,
            )
            self.assertEqual(broken["status"], "fail")
            self.assertIn("schema_version must be 1", "\n".join(broken["errors"]))

    def test_candidate_board_must_be_qualified_and_board_selected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            fixture = _make_temp_repo(tmp_dir, qualify_aarch64=False)
            evidence_root: Path = fixture["evidence_root"]
            _write_manifest(
                evidence_root, "config-1-x86_64-primary", _x86_evidence(evidence_root)
            )
            _write_manifest(
                evidence_root,
                "config-2-aarch64-physical",
                _aarch64_evidence(evidence_root),
            )
            report = qualification.run_fleet_drill(
                fixture["matrix_path"],
                repo_root=fixture["repo_root"],
                evidence_root=evidence_root,
                interface_path=INTERFACE_PATH,
            )
            self.assertEqual(report["status"], "incomplete")
            second = report["configurations"][1]
            self.assertEqual(second["result"], "blocked")
            codes = {item["code"] for item in second["blockers"]}
            self.assertIn("board_candidate_not_qualified_physical", codes)
            self.assertEqual(
                report["physical_qualification"]["second_physical"], "blocked"
            )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            fixture = _make_temp_repo(tmp_dir, select_aarch64=False)
            evidence_root: Path = fixture["evidence_root"]
            record = _aarch64_evidence(evidence_root)
            _write_manifest(evidence_root, "config-2-aarch64-physical", record)
            report = qualification.run_fleet_drill(
                fixture["matrix_path"],
                repo_root=fixture["repo_root"],
                evidence_root=evidence_root,
                interface_path=INTERFACE_PATH,
            )
            # Physical evidence for an unselected configuration fails closed.
            self.assertEqual(report["status"], "fail")
            self.assertIn(
                "requires the matrix configuration to bind a platform/boards physical candidate",
                "\n".join(report["errors"]),
            )
            self.assertEqual(
                report["physical_qualification"]["second_physical"], "blocked"
            )


class DocumentationContractTests(unittest.TestCase):
    def test_readme_documents_interfaces_blockers_collection_and_removal(self) -> None:
        readme = (QUAL_DIR / "README.md").read_text(encoding="utf-8")
        for required in (
            "Portable Board Interfaces",
            "Blockers",
            "Evidence Collection Procedure",
            "Removal Plan",
            "second_physical=blocked",
            "aarch64_serial=blocked",
            "emulated",
            "FLEET_DRILL status=incomplete",
        ):
            self.assertIn(required, readme)


if __name__ == "__main__":
    unittest.main()
