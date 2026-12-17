"""Positive and negative unit tests for AuxOS BOARD matrix validation."""

from __future__ import annotations

from contextlib import redirect_stderr
from hashlib import sha256
import io
import json
from pathlib import Path
import tempfile
import unittest

import validate

BOARDS_DIR = Path(__file__).resolve().parent
REGISTRY_PATH = BOARDS_DIR / "registry.json"


def _load_repo_fixtures() -> tuple[dict, dict[str, dict]]:
    registry = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
    boards = {}
    for entry in registry["boards"]:
        board_path = BOARDS_DIR / entry["path"]
        boards[entry["id"]] = json.loads(board_path.read_text(encoding="utf-8"))
    return registry, boards


def _write_temp_registry(
    temp_dir: Path, registry: dict, boards: dict[str, dict]
) -> Path:
    boards_sub = temp_dir / "boards"
    boards_sub.mkdir(parents=True, exist_ok=True)
    for entry in registry.get("boards", []):
        board_id = entry.get("id")
        if board_id in boards:
            out_path = temp_dir / entry["path"]
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(
                json.dumps(boards[board_id], indent=2), encoding="utf-8"
            )
    reg_path = temp_dir / "registry.json"
    reg_path.write_text(json.dumps(registry, indent=2), encoding="utf-8")
    return reg_path


def _write_evidence(temp_dir: Path, rel_name: str, content: str) -> tuple[str, str]:
    ev_path = temp_dir / "evidence" / rel_name
    ev_path.parent.mkdir(parents=True, exist_ok=True)
    raw = content.encode("utf-8")
    ev_path.write_bytes(raw)
    return rel_name, sha256(raw).hexdigest()


def _find_peripheral(board: dict, subsystem: str) -> dict:
    for peripheral in board["peripherals"]:
        if peripheral["subsystem"] == subsystem:
            return peripheral
    raise AssertionError(f"subsystem {subsystem} not found")


def _measured_identity_for(device_class: str) -> dict:
    if device_class == "iommu_vtd":
        return {
            "vendor_id": "ACPI:DMAR",
            "device_id": "DRHD:0xfed90000",
            "subsystem_id": None,
            "revision": "0x60",
            "identity_status": "measured_hardware",
        }
    if device_class == "acpi_power_reset":
        return {
            "vendor_id": "ACPI:FADT",
            "device_id": "PM1A:0x00001804",
            "subsystem_id": "OEM:LENOVO",
            "revision": "0x06",
            "identity_status": "measured_hardware",
        }
    if device_class == "serial_uart_16550":
        return {
            "vendor_id": "PNP0501",
            "device_id": "IO:0x03f8",
            "subsystem_id": None,
            "revision": "16550A",
            "identity_status": "measured_hardware",
        }
    return {
        "vendor_id": "0x8086",
        "device_id": "0x7d67",
        "subsystem_id": "0x17aa:0x3360",
        "revision": "0x04",
        "identity_status": "measured_hardware",
    }


class BoardMatrixValidatorTests(unittest.TestCase):
    def test_repo_matrices_pass_and_stay_honestly_unprobed(self) -> None:
        registry, boards, errors = validate.validate_registry(REGISTRY_PATH)
        self.assertEqual(errors, [])
        self.assertIsNotNone(registry)
        self.assertEqual(
            set(boards.keys()),
            {"primary-x86_64", "alternate-x86_64", "qemu-q35-reference"},
        )
        for phys_id in ("primary-x86_64", "alternate-x86_64"):
            board = boards[phys_id]
            self.assertEqual(board["qualification_status"], "candidate")
            for peripheral in board["peripherals"]:
                self.assertEqual(peripheral["status"], "candidate")
                self.assertIsNone(peripheral["evidence_ref"])
                self.assertIsNone(peripheral["evidence_sha256"])
                self.assertNotEqual(
                    peripheral["identity"]["identity_status"], "measured_hardware"
                )

    def test_qemu_reference_matches_pinned_edk2_and_has_no_fabricated_iommu_pci_id(
        self,
    ) -> None:
        _, boards, errors = validate.validate_registry(REGISTRY_PATH)
        self.assertEqual(errors, [])
        qemu = boards["qemu-q35-reference"]
        self.assertEqual(
            qemu["firmware"]["measured_build_sha256"],
            "33090cc07675baa5190d9f1e84bf5176b33bcbfa9bacac522961150cdb6dbb2a",
        )
        self.assertEqual(
            qemu["firmware"]["vars_template_sha256"],
            "5d2ac383371b408398accee7ec27c8c09ea5b74a0de0ceea6513388b15be5d1e",
        )
        iommu = _find_peripheral(qemu, "dma_iommu")
        self.assertEqual(iommu["identity"]["vendor_id"], "ACPI:DMAR")
        self.assertIsNone(iommu["identity"]["device_id"])

    def test_gap_report_is_deterministic_across_runs(self) -> None:
        registry, boards, errors = validate.validate_registry(REGISTRY_PATH)
        self.assertEqual(errors, [])
        assert registry is not None

        first_json = json.dumps(
            validate.build_gap_report(registry, boards), indent=2, sort_keys=True
        )
        second_json = json.dumps(
            validate.build_gap_report(registry, boards), indent=2, sort_keys=True
        )
        self.assertEqual(first_json, second_json)

        first_md = validate.format_gap_report_markdown(
            validate.build_gap_report(registry, boards)
        )
        second_md = validate.format_gap_report_markdown(
            validate.build_gap_report(registry, boards)
        )
        self.assertEqual(first_md, second_md)
        self.assertIn("primary-x86_64", first_md)
        self.assertIn("alternate-x86_64", first_md)
        self.assertIn("Emulated Reference Boards", first_md)

    def test_cli_writes_markdown_and_json_reports_to_isolated_temp_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            md_out = tmp_dir / "gaps.md"
            json_out = tmp_dir / "gaps.json"
            self.assertEqual(
                validate.main(["--report", "markdown", "--output", str(md_out)]),
                0,
            )
            self.assertEqual(
                validate.main(["--report", "json", "--output", str(json_out)]),
                0,
            )
            self.assertTrue(md_out.read_text(encoding="utf-8").startswith("# AuxOS BOARD"))
            parsed = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(parsed["primary_board"], "primary-x86_64")
            self.assertEqual(parsed["alternate_boards"], ["alternate-x86_64"])

    def test_accepts_measured_physical_device_with_real_evidence_and_sha256(self) -> None:
        registry, boards = _load_repo_fixtures()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            ev_ref, ev_sha = _write_evidence(
                tmp_dir, "metal-serial.log", "COM1 0x3F8 UEFI memory map OK\n"
            )
            serial = _find_peripheral(boards["primary-x86_64"], "serial_debug")
            serial["status"] = "detected"
            serial["identity"] = _measured_identity_for("serial_uart_16550")
            serial["evidence_ref"] = ev_ref
            serial["evidence_sha256"] = ev_sha

            reg_path = _write_temp_registry(tmp_dir, registry, boards)
            _, _, errors = validate.validate_registry(reg_path)
            self.assertEqual(errors, [])

    def test_accepts_fully_qualified_physical_board_with_real_evidence(self) -> None:
        registry, boards = _load_repo_fixtures()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            ev_ref, ev_sha = _write_evidence(
                tmp_dir, "g1-hardware-probe.json", '{"verified": true}\n'
            )
            primary = boards["primary-x86_64"]
            primary["qualification_status"] = "qualified_physical"
            primary["board_identity"]["board_revision"] = "Rev 1.2"
            primary["cpu_chipset"]["cpuid_signature"] = "0x000c0662"
            primary["firmware"]["measured_version"] = "M5GKT20A"
            primary["firmware"]["measured_build_sha256"] = "a" * 64
            primary["iommu"]["iommu_group_layout"] = "groups_0_to_14_isolated"
            for peripheral in primary["peripherals"]:
                if peripheral["subsystem"] in validate.PHYSICAL_CORE_SUBSYSTEMS:
                    peripheral["status"] = "qualified"
                    peripheral["identity"] = _measured_identity_for(
                        peripheral["device_class"]
                    )
                    peripheral["evidence_ref"] = ev_ref
                    peripheral["evidence_sha256"] = ev_sha

            reg_path = _write_temp_registry(tmp_dir, registry, boards)
            _, _, errors = validate.validate_registry(reg_path)
            self.assertEqual(errors, [])

    def test_rejects_source_file_as_evidence_and_source_dir_as_evidence_root(self) -> None:
        registry, boards = _load_repo_fixtures()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            readme = tmp_dir / "README.md"
            readme.write_text("# board readme\n", encoding="utf-8")
            readme_sha = sha256(readme.read_bytes()).hexdigest()

            npu = _find_peripheral(boards["primary-x86_64"], "npu")
            npu["status"] = "qualified"
            npu["identity"] = _measured_identity_for("npu_accelerator")
            npu["evidence_ref"] = "README.md"
            npu["evidence_sha256"] = readme_sha

            reg_path = _write_temp_registry(tmp_dir, registry, boards)
            # Default evidence_root is <tmp_dir>/evidence, so README.md fails existence check.
            _, _, errors = validate.validate_registry(reg_path)
            self.assertTrue(any("does not exist under evidence root" in err for err in errors), errors)

            # Explicitly pointing --evidence-root at source dir or boards/ subdir is rejected.
            _, _, root_errors = validate.validate_registry(reg_path, evidence_root=tmp_dir)
            self.assertTrue(
                any("must be a dedicated evidence directory" in err for err in root_errors),
                root_errors,
            )
            _, _, sub_errors = validate.validate_registry(
                reg_path, evidence_root=tmp_dir / "boards"
            )
            self.assertTrue(
                any("must not contain board source file" in err for err in sub_errors),
                sub_errors,
            )

    def test_rejects_evidence_sha256_mismatch(self) -> None:
        registry, boards = _load_repo_fixtures()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            ev_ref, _ = _write_evidence(tmp_dir, "probe.log", "actual probe output\n")
            gpu = _find_peripheral(boards["primary-x86_64"], "gpu")
            gpu["status"] = "detected"
            gpu["identity"] = _measured_identity_for("gpu_compute_and_render")
            gpu["evidence_ref"] = ev_ref
            gpu["evidence_sha256"] = "0" * 64

            reg_path = _write_temp_registry(tmp_dir, registry, boards)
            _, _, errors = validate.validate_registry(reg_path)
            self.assertTrue(any("evidence_sha256 mismatch" in err for err in errors), errors)

    def test_validate_board_direct_call_enforces_evidence_existence(self) -> None:
        _, boards = _load_repo_fixtures()
        with tempfile.TemporaryDirectory() as tmp:
            evidence_dir = Path(tmp) / "evidence"
            evidence_dir.mkdir()
            nic = _find_peripheral(boards["primary-x86_64"], "network_wired")
            nic["status"] = "functional"
            nic["identity"] = _measured_identity_for("ethernet_wired_nic")
            nic["evidence_ref"] = "nonexistent.log"
            nic["evidence_sha256"] = "b" * 64

            errors = validate.validate_board(boards["primary-x86_64"], evidence_dir)
            self.assertTrue(
                any("does not exist under evidence root" in err for err in errors),
                errors,
            )

    def test_rejects_physical_unsupported_without_diagnostic_evidence(self) -> None:
        registry, boards = _load_repo_fixtures()
        gpu = _find_peripheral(boards["primary-x86_64"], "gpu")
        gpu["status"] = "unsupported"
        gpu["evidence_ref"] = None
        gpu["evidence_sha256"] = None

        with tempfile.TemporaryDirectory() as tmp:
            reg_path = _write_temp_registry(Path(tmp), registry, boards)
            _, _, errors = validate.validate_registry(reg_path)
            joined = "\n".join(errors)
            self.assertIn("evidence_ref must be a non-empty relative artifact path", joined)
            self.assertIn("evidence_sha256 must be a 64-char lowercase hex SHA-256", joined)

    def test_accepts_physical_unsupported_with_diagnostic_evidence(self) -> None:
        registry, boards = _load_repo_fixtures()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            ev_ref, ev_sha = _write_evidence(
                tmp_dir, "nprobe-unsupported.json", '{"npu_supported": false}\n'
            )
            npu = _find_peripheral(boards["primary-x86_64"], "npu")
            npu["status"] = "unsupported"
            npu["identity"]["identity_status"] = "documented_spec"
            npu["evidence_ref"] = ev_ref
            npu["evidence_sha256"] = ev_sha

            reg_path = _write_temp_registry(tmp_dir, registry, boards)
            _, _, errors = validate.validate_registry(reg_path)
            self.assertEqual(errors, [])

    def test_rejects_garbage_measured_ids_that_bypass_denylists(self) -> None:
        for bad_vendor, bad_device, bad_rev, bad_subsys in (
            ("pending", "TBD-probe", "?", "x"),
            ("0x8086", "0x7D67", "0x04", "0x17aa:0x3360"),  # uppercase hex rejected
            ("8086", "7d67", "04", "17aa:3360"),  # missing 0x prefix
            ("0x8086", "0x7d67", "0x04", "0x17aa"),  # incomplete subsystem_id
        ):
            with self.subTest(ids=(bad_vendor, bad_device, bad_rev, bad_subsys)):
                registry, boards = _load_repo_fixtures()
                with tempfile.TemporaryDirectory() as tmp:
                    tmp_dir = Path(tmp)
                    ev_ref, ev_sha = _write_evidence(tmp_dir, "gpu.log", "probe\n")
                    gpu = _find_peripheral(boards["primary-x86_64"], "gpu")
                    gpu["status"] = "detected"
                    gpu["identity"] = {
                        "vendor_id": bad_vendor,
                        "device_id": bad_device,
                        "subsystem_id": bad_subsys,
                        "revision": bad_rev,
                        "identity_status": "measured_hardware",
                    }
                    gpu["evidence_ref"] = ev_ref
                    gpu["evidence_sha256"] = ev_sha

                    reg_path = _write_temp_registry(tmp_dir, registry, boards)
                    _, _, errors = validate.validate_registry(reg_path)
                    self.assertTrue(
                        any("measured PCI" in err or "measured physical PCI" in err for err in errors),
                        errors,
                    )

    def test_rejects_detected_functional_or_qualified_without_measured_identity_and_evidence(
        self,
    ) -> None:
        for claimed_status in ("detected", "functional", "qualified"):
            with self.subTest(claimed_status=claimed_status):
                registry, boards = _load_repo_fixtures()
                gpu = _find_peripheral(boards["primary-x86_64"], "gpu")
                gpu["status"] = claimed_status
                with tempfile.TemporaryDirectory() as tmp:
                    reg_path = _write_temp_registry(Path(tmp), registry, boards)
                    _, _, errors = validate.validate_registry(reg_path)
                    joined = "\n".join(errors)
                    self.assertIn("requires identity_status 'measured_hardware'", joined)
                    self.assertIn("evidence_ref must be a non-empty relative artifact path", joined)
                    self.assertIn("evidence_sha256 must be a 64-char lowercase hex", joined)

    def test_rejects_evidence_path_traversal(self) -> None:
        registry, boards = _load_repo_fixtures()
        storage = _find_peripheral(boards["primary-x86_64"], "storage")
        storage["status"] = "detected"
        storage["identity"] = _measured_identity_for("nvme_block_controller")
        storage["evidence_ref"] = "../README.md"
        storage["evidence_sha256"] = "c" * 64

        with tempfile.TemporaryDirectory() as tmp:
            reg_path = _write_temp_registry(Path(tmp), registry, boards)
            _, _, errors = validate.validate_registry(reg_path)
            self.assertTrue(
                any("without '..' traversal" in err for err in errors), errors
            )

    def test_rejects_empty_evidence_file(self) -> None:
        registry, boards = _load_repo_fixtures()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            ev_ref, ev_sha = _write_evidence(tmp_dir, "empty.log", "")
            serial = _find_peripheral(boards["primary-x86_64"], "serial_debug")
            serial["status"] = "detected"
            serial["identity"] = _measured_identity_for("serial_uart_16550")
            serial["evidence_ref"] = ev_ref
            serial["evidence_sha256"] = ev_sha

            reg_path = _write_temp_registry(tmp_dir, registry, boards)
            _, _, errors = validate.validate_registry(reg_path)
            self.assertTrue(any("must not be an empty file" in err for err in errors), errors)

    def test_rejects_candidate_with_non_null_evidence_or_measured_identity(self) -> None:
        registry, boards = _load_repo_fixtures()
        npu = _find_peripheral(boards["primary-x86_64"], "npu")
        npu["identity"]["identity_status"] = "measured_hardware"
        npu["evidence_ref"] = "premature.log"
        npu["evidence_sha256"] = "d" * 64

        with tempfile.TemporaryDirectory() as tmp:
            reg_path = _write_temp_registry(Path(tmp), registry, boards)
            _, _, errors = validate.validate_registry(reg_path)
            joined = "\n".join(errors)
            self.assertIn("candidate device must have evidence_ref set to null", joined)
            self.assertIn("candidate device must have evidence_sha256 set to null", joined)
            self.assertIn("candidate device cannot claim identity_status 'measured_hardware'", joined)

    def test_rejects_emulated_vm_claiming_physical_qualified_status(self) -> None:
        registry, boards = _load_repo_fixtures()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            ev_ref, ev_sha = _write_evidence(tmp_dir, "qemu.log", "qemu boot\n")
            qemu = boards["qemu-q35-reference"]
            qemu["qualification_status"] = "qualified_physical"
            serial = _find_peripheral(qemu, "serial_debug")
            serial["status"] = "qualified"
            serial["identity"] = _measured_identity_for("serial_uart_16550")
            serial["evidence_ref"] = ev_ref
            serial["evidence_sha256"] = ev_sha

            reg_path = _write_temp_registry(tmp_dir, registry, boards)
            _, _, errors = validate.validate_registry(reg_path)
            joined = "\n".join(errors)
            self.assertIn("emulated_vm board must use qualification_status 'emulated_only'", joined)
            self.assertIn("emulated_vm board cannot claim physical 'qualified' device status", joined)

    def test_rejects_missing_required_subsystem(self) -> None:
        for removed in sorted(validate.REQUIRED_SUBSYSTEMS):
            with self.subTest(removed_subsystem=removed):
                registry, boards = _load_repo_fixtures()
                boards["primary-x86_64"]["peripherals"] = [
                    p
                    for p in boards["primary-x86_64"]["peripherals"]
                    if p["subsystem"] != removed
                ]
                with tempfile.TemporaryDirectory() as tmp:
                    reg_path = _write_temp_registry(Path(tmp), registry, boards)
                    _, _, errors = validate.validate_registry(reg_path)
                    self.assertTrue(
                        any(f"missing required subsystems: {removed}" in err for err in errors),
                        errors,
                    )

    def test_rejects_missing_alternate_board_in_registry(self) -> None:
        registry, boards = _load_repo_fixtures()
        registry["alternate_boards"] = []
        registry["boards"] = [
            entry for entry in registry["boards"] if entry["id"] != "alternate-x86_64"
        ]
        with tempfile.TemporaryDirectory() as tmp:
            reg_path = _write_temp_registry(Path(tmp), registry, boards)
            _, _, errors = validate.validate_registry(reg_path)
            self.assertTrue(
                any("alternate_boards must be a non-empty list" in err for err in errors),
                errors,
            )

    def test_rejects_same_vendor_alternate_board(self) -> None:
        registry, boards = _load_repo_fixtures()
        boards["alternate-x86_64"]["cpu_chipset"]["vendor"] = "Intel"
        with tempfile.TemporaryDirectory() as tmp:
            reg_path = _write_temp_registry(Path(tmp), registry, boards)
            _, _, errors = validate.validate_registry(reg_path)
            self.assertTrue(
                any("distinct cpu_chipset.vendor" in err for err in errors),
                errors,
            )

    def test_rejects_invalid_status_enum(self) -> None:
        registry, boards = _load_repo_fixtures()
        _find_peripheral(boards["alternate-x86_64"], "display")["status"] = "shipping"
        with tempfile.TemporaryDirectory() as tmp:
            reg_path = _write_temp_registry(Path(tmp), registry, boards)
            _, _, errors = validate.validate_registry(reg_path)
            self.assertTrue(
                any("invalid status 'shipping'" in err for err in errors),
                errors,
            )

    def test_rejects_physical_board_claiming_qualified_with_unqualified_devices(self) -> None:
        registry, boards = _load_repo_fixtures()
        boards["primary-x86_64"]["qualification_status"] = "qualified_physical"
        with tempfile.TemporaryDirectory() as tmp:
            reg_path = _write_temp_registry(Path(tmp), registry, boards)
            _, _, errors = validate.validate_registry(reg_path)
            joined = "\n".join(errors)
            self.assertIn("qualified_physical board requires measured", joined)
            self.assertIn("qualified_physical board has unqualified core subsystems", joined)

    def test_rejects_boolean_schema_version_and_unlisted_board(self) -> None:
        registry, boards = _load_repo_fixtures()
        boards["primary-x86_64"]["schema_version"] = True
        registry["emulated_reference_boards"] = []
        with tempfile.TemporaryDirectory() as tmp:
            reg_path = _write_temp_registry(Path(tmp), registry, boards)
            _, _, errors = validate.validate_registry(reg_path)
            joined = "\n".join(errors)
            self.assertIn("primary-x86_64: schema_version must be 1", joined)
            self.assertIn("not referenced by primary_board", joined)

    def test_cli_returns_nonzero_on_invalid_registry(self) -> None:
        registry, boards = _load_repo_fixtures()
        _find_peripheral(boards["primary-x86_64"], "npu")["status"] = "qualified"
        with tempfile.TemporaryDirectory() as tmp:
            reg_path = _write_temp_registry(Path(tmp), registry, boards)
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                code = validate.main(["--registry", str(reg_path)])
            self.assertEqual(code, 1)
            self.assertIn("primary-x86_64.npu", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
