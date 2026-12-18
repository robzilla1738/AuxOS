"""Deterministic tests for the AuxOS G4 software gate harness."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
G4_DIR = HERE.parent
REPO_ROOT = G4_DIR.parents[1]
sys.path.insert(0, str(G4_DIR))

import gate  # noqa: E402


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _write_build(root: Path, files: dict[str, bytes]) -> None:
    for relative, data in files.items():
        _write(root / relative, data)


class DeclaredConfigTests(unittest.TestCase):
    def test_declared_configs_are_valid_and_honest(self) -> None:
        result = gate.check_declared_configs(REPO_ROOT)
        self.assertEqual(result["status"], "pass")
        self.assertEqual(result["failures"], [])
        by_id = {entry["id"]: entry for entry in result["configurations"]}
        self.assertEqual(by_id["host-aarch64-apple-darwin"]["status"], "available")
        self.assertEqual(by_id["qemu-q35-reference"]["status"], "emulated_declared")
        for config_id in (
            "self-host-auxos",
            "clean-machine",
            "primary-x86_64",
            "alternate-x86_64",
        ):
            self.assertEqual(by_id[config_id]["status"], "blocked")
            self.assertTrue(by_id[config_id]["blocker"])


class ManifestDigestTests(unittest.TestCase):
    def test_current_manifest_digests_verify(self) -> None:
        result = gate.verify_manifest_digests(REPO_ROOT)
        self.assertEqual(result["status"], "pass")
        self.assertEqual(result["failures"], [])
        self.assertTrue(all(result["checks"].values()))
        self.assertRegex(result["declared_manifest_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(
            result["declared_payload_digests"]["planning/auxos.graph.json"],
            gate.sha256_file(REPO_ROOT / "planning/auxos.graph.json"),
        )
        self.assertEqual(
            result["declared_payload_digests"]["Cargo.lock"],
            gate.sha256_file(REPO_ROOT / "Cargo.lock"),
        )

    def test_manifest_digest_mismatch_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            graph = b'{"tasks":[]}\n'
            roadmap = b"# Roadmap\n"
            lock = b"lockfile-v1\n"
            definitions = b'{"task":"PROOF"}\n'
            _write(root / "planning/auxos.graph.json", graph)
            _write(root / "planning/AuxOS-Roadmap.md", roadmap)
            _write(root / "Cargo.lock", lock)
            _write(root / "proofs/authority/definitions.json", definitions)
            pins = {
                "schema_version": 1,
                "handoff": {
                    "graph_path": "planning/auxos.graph.json",
                    "graph_sha256": hashlib.sha256(graph).hexdigest(),
                    "roadmap_path": "planning/AuxOS-Roadmap.md",
                    "roadmap_sha256": hashlib.sha256(roadmap).hexdigest(),
                },
                "cargo_dependencies": {
                    "lockfile": "Cargo.lock",
                    "lockfile_sha256": hashlib.sha256(lock).hexdigest(),
                    "offline": True,
                    "external_crates_allowed": 0,
                },
            }
            _write(
                root / "build/pins.lock.json",
                json.dumps(pins, sort_keys=True).encode("utf-8"),
            )
            good = gate.verify_manifest_digests(root)
            self.assertEqual(good["status"], "pass")
            self.assertEqual(good["failures"], [])

            _write(root / "Cargo.lock", b"tampered-lockfile\n")
            bad = gate.verify_manifest_digests(root)
            self.assertEqual(bad["status"], "fail")
            self.assertFalse(bad["checks"]["cargo_lock_digest_matches"])
            self.assertIn("declared digest mismatch for cargo_lock", bad["failures"])

    def test_manifest_path_traversal_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            pins = {
                "schema_version": 1,
                "handoff": {
                    "graph_path": "../outside.json",
                    "graph_sha256": "a" * 64,
                    "roadmap_path": "planning/AuxOS-Roadmap.md",
                    "roadmap_sha256": "b" * 64,
                },
                "cargo_dependencies": {
                    "lockfile": "/etc/hosts",
                    "lockfile_sha256": "c" * 64,
                    "offline": True,
                    "external_crates_allowed": 0,
                },
            }
            _write(
                root / "build/pins.lock.json",
                json.dumps(pins, sort_keys=True).encode("utf-8"),
            )
            result = gate.verify_manifest_digests(root)
            self.assertEqual(result["status"], "fail")
            self.assertTrue(
                any("escapes base directory" in detail for detail in result["failures"])
            )
            self.assertFalse(result["checks"]["graph_digest_matches"])
            self.assertFalse(result["checks"]["cargo_lock_digest_matches"])


class UnsignedPayloadComparisonTests(unittest.TestCase):
    def test_byte_identical_comparison_and_negative_controls(self) -> None:
        files = {
            "boot/kernel.image": b"\x7fAUXOS" + bytes(range(64)) * 2,
            "manifest.json": b'{"schema":1,"unsigned":true}\n',
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            build_a = root / "build-a"
            build_b = root / "build-b-with-a-longer-directory-name"
            _write_build(build_a, files)
            _write_build(build_b, files)

            passed = gate.compare_unsigned_builds(build_a, build_b)
            self.assertEqual(passed["status"], "pass")
            self.assertTrue(passed["byte_identical"])
            self.assertTrue(passed["unsigned"])
            self.assertEqual(passed["payload_count"], 2)
            self.assertEqual(passed["mismatches"], [])
            self.assertRegex(passed["manifest_sha256"], r"^[0-9a-f]{64}$")

            same_directory = gate.compare_unsigned_builds(build_a, build_a)
            self.assertEqual(same_directory["status"], "fail")

            tampered = dict(files)
            tampered["boot/kernel.image"] = files["boot/kernel.image"][:-1] + b"!"
            _write_build(build_b, tampered)
            mismatch = gate.compare_unsigned_builds(build_a, build_b)
            self.assertEqual(mismatch["status"], "fail")
            self.assertFalse(mismatch["byte_identical"])
            self.assertEqual(mismatch["mismatches"][0]["kind"], "content_mismatch")

            _write_build(build_b, files)
            _write(build_a / "boot/kernel.image.sig", b"signature-sidecar")
            signed = gate.compare_unsigned_builds(build_a, build_b)
            self.assertEqual(signed["status"], "fail")
            self.assertFalse(signed["unsigned"])
            self.assertTrue(
                any("signature sidecars" in detail for detail in signed["failures"])
            )
            (build_a / "boot/kernel.image.sig").unlink()

            (build_b / "boot/kernel.image").unlink()
            missing = gate.compare_unsigned_builds(build_a, build_b)
            self.assertEqual(missing["status"], "fail")
            self.assertEqual(missing["mismatches"][0]["kind"], "missing_on_b")

    def test_symlinked_payload_directory_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            build_a = root / "build-a"
            build_b = root / "build-b"
            external = root / "external"
            external.mkdir()
            _write(external / "secret.bin", b"outside payload")
            _write_build(build_a, {"manifest.json": b'{"schema":1}\n'})
            _write_build(build_b, {"manifest.json": b'{"schema":1}\n'})
            (build_a / "linked").symlink_to(external, target_is_directory=True)
            result = gate.compare_unsigned_builds(build_a, build_b)
            self.assertEqual(result["status"], "fail")
            self.assertFalse(result["unsigned"])
            self.assertTrue(
                any(
                    "symlinks" in detail and "linked" in detail
                    for detail in result["failures"]
                ),
                result["failures"],
            )
            self.assertEqual(result["payload_count"], 1)


class ProofScopeTests(unittest.TestCase):
    def test_proof_scope_is_published_with_open_claim(self) -> None:
        result = gate.check_proof_scope(REPO_ROOT)
        self.assertEqual(result["status"], "pass")
        self.assertTrue(result["published"])
        self.assertEqual(result["proof_artifacts"], 4)
        self.assertEqual(result["obligations_checked"], 31)
        self.assertEqual(result["pinned_definitions"], 10)
        self.assertEqual(result["open_concurrency_claims"], 1)
        self.assertEqual(
            result["publication"]["recorded_evidence"]["status"], "verified"
        )
        publication = result["publication"]
        self.assertEqual(publication["scope"]["machine_features"], [])
        self.assertTrue(publication["assumptions"])
        self.assertTrue(publication["unsupported_cases"])
        self.assertTrue(
            any(
                claim["id"] == "concurrent_transfer_weak_memory_refinement"
                and claim["status"] == "open"
                for claim in publication["open_claims"]
            )
        )
        self.assertEqual(
            result["scope_sha256"],
            hashlib.sha256(gate.canonical_json(publication)).hexdigest(),
        )

    def test_proof_manifest_path_traversal_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            shutil.copytree(
                REPO_ROOT / "proofs/authority", root / "proofs/authority"
            )
            definitions_path = root / "proofs/authority/definitions.json"
            definitions = json.loads(definitions_path.read_text(encoding="utf-8"))
            for relative in definitions["pinned_definitions"]:
                destination = root / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(REPO_ROOT / relative, destination)
            definitions["pinned_definitions"]["../outside.txt"] = "a" * 64
            definitions["proof_files"]["../evil.smt2"] = {
                "sha256": "b" * 64,
                "obligations": [],
            }
            definitions_path.write_text(
                json.dumps(definitions, sort_keys=True) + "\n", encoding="utf-8"
            )
            result = gate.check_proof_scope(root)
            self.assertEqual(result["status"], "fail")
            self.assertFalse(result["published"])
            self.assertTrue(
                any(
                    "pinned definition ../outside.txt path escapes base directory" in detail
                    for detail in result["failures"]
                ),
                result["failures"],
            )
            self.assertTrue(
                any(
                    "proof artifact ../evil.smt2 path escapes base directory" in detail
                    for detail in result["failures"]
                ),
                result["failures"],
            )

    def test_tampered_proof_artifact_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            shutil.copytree(
                REPO_ROOT / "proofs/authority", root / "proofs/authority"
            )
            definitions = json.loads(
                (root / "proofs/authority/definitions.json").read_text(encoding="utf-8")
            )
            for relative in definitions["pinned_definitions"]:
                destination = root / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(REPO_ROOT / relative, destination)
            valid = gate.check_proof_scope(root)
            self.assertEqual(valid["status"], "pass")
            self.assertTrue(valid["published"])

            artifact = root / "proofs/authority/attenuation.smt2"
            artifact.write_bytes(artifact.read_bytes() + b"\n")
            tampered = gate.check_proof_scope(root)
            self.assertEqual(tampered["status"], "fail")
            self.assertFalse(tampered["published"])
            self.assertTrue(
                any(
                    "proof artifact digest mismatch: attenuation.smt2" in detail
                    for detail in tampered["failures"]
                )
            )


class ActivationRehearsalTests(unittest.TestCase):
    def test_activation_and_restore_rehearsal_is_deterministic(self) -> None:
        first = gate.run_activation_rehearsal(REPO_ROOT)
        second = gate.run_activation_rehearsal(REPO_ROOT)
        self.assertEqual(first, second)
        self.assertEqual(first["status"], "pass_software_only")
        self.assertEqual(first["failures"], [])
        self.assertEqual(first["scenarios"], 24)
        self.assertEqual(first["activation_scenarios"], 18)
        self.assertEqual(first["rollback_scenarios"], 6)
        self.assertTrue(first["acknowledged_data_intact"])
        self.assertGreater(first["acknowledged_sector_checks"], 0)
        self.assertGreater(first["activation"]["previous_roots"], 0)
        self.assertGreater(first["activation"]["next_roots"], 0)
        self.assertEqual(first["rejections"]["cases"], 4)
        self.assertEqual(first["rejections"]["rejected"], 4)
        self.assertEqual(first["rejections"]["never_active"], 4)
        self.assertEqual(
            first["update_fixture"]["classification"],
            "TEST_SIGNING_KEYS_ONLY_NOT_FOR_PRODUCTION",
        )

    def test_update_fixture_wrong_classification_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            destination = root / "services/update/fixtures/test_update_keys.json"
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(
                REPO_ROOT / "services/update/fixtures/test_update_keys.json",
                destination,
            )
            valid = gate.check_update_fixture(root)
            self.assertEqual(valid["status"], "pass")

            document = json.loads(destination.read_text(encoding="utf-8"))
            document["classification"] = "PRODUCTION_SIGNING_KEYS"
            destination.write_text(
                json.dumps(document, sort_keys=True) + "\n", encoding="utf-8"
            )
            invalid = gate.check_update_fixture(root)
            self.assertEqual(invalid["status"], "fail")
            self.assertTrue(
                any("wrong classification" in detail for detail in invalid["failures"])
            )


class PriorGateAggregationTests(unittest.TestCase):
    def test_current_reports_aggregate_without_integrity_failures(self) -> None:
        prior = gate.aggregate_prior_gates(REPO_ROOT)
        self.assertEqual(prior["evidence_integrity"], "pass")
        self.assertEqual(prior["failures"], [])
        self.assertGreaterEqual(prior["verified_report_count"], 26)
        self.assertFalse(prior["rerun_performed"])
        self.assertEqual(prior["status"], "incomplete")
        for gate_id in ("G0", "G1", "G2", "G3"):
            self.assertIn(gate_id, prior["prior_gates"])
        for task_id in ("G3", "PATCH", "PROOF", "REGISTRY", "FLEET", "LIFE"):
            self.assertIn(task_id, prior["direct_requirements"])
        self.assertTrue(
            prior["direct_requirements"]["PROOF"]["passed_report_verified"]
        )
        self.assertEqual(prior["direct_requirements"]["PROOF"]["status"], "passed_report_verified")
        self.assertIn("G3", prior["prior_gates"])

    def test_tampered_ledger_digest_is_detected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "planning").mkdir(parents=True, exist_ok=True)
            shutil.copy2(
                REPO_ROOT / "planning/auxos.graph.json",
                root / "planning/auxos.graph.json",
            )
            shutil.copy2(
                REPO_ROOT / "planning/AuxOS-Roadmap.md",
                root / "planning/AuxOS-Roadmap.md",
            )
            report_path = root / "evidence/PROOF/report.json"
            report_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO_ROOT / "planning/evidence/PROOF/report.json", report_path)
            state = {
                "graph_sha256": gate.sha256_file(root / "planning/auxos.graph.json"),
                "roadmap_sha256": gate.sha256_file(root / "planning/AuxOS-Roadmap.md"),
                "passed": {
                    "PROOF": {
                        "artifact": "evidence/PROOF/report.json",
                        "sha256": gate.sha256_file(report_path),
                    }
                },
            }
            state_path = root / "state.json"
            state_path.write_text(
                json.dumps(state, sort_keys=True) + "\n", encoding="utf-8"
            )
            good = gate.aggregate_prior_gates(root, state_path)
            self.assertEqual(good["evidence_integrity"], "pass")
            self.assertEqual(good["verified_report_count"], 1)

            state["passed"]["PROOF"]["sha256"] = "0" * 64
            state_path.write_text(
                json.dumps(state, sort_keys=True) + "\n", encoding="utf-8"
            )
            bad = gate.aggregate_prior_gates(root, state_path)
            self.assertEqual(bad["evidence_integrity"], "fail")
            self.assertTrue(
                any(
                    "sha256 mismatch" in detail
                    for detail in bad["failures"]
                )
            )
            self.assertEqual(bad["verified_report_count"], 0)

    def test_prior_artifact_path_traversal_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            state = {
                "graph_sha256": "0" * 64,
                "roadmap_sha256": "0" * 64,
                "passed": {
                    "PROOF": {
                        "artifact": "../outside.json",
                        "sha256": "0" * 64,
                    }
                },
            }
            state_path = root / "state.json"
            state_path.write_text(
                json.dumps(state, sort_keys=True) + "\n", encoding="utf-8"
            )
            result = gate.aggregate_prior_gates(root, state_path)
            self.assertEqual(result["evidence_integrity"], "fail")
            self.assertEqual(result["verified_report_count"], 0)
            self.assertTrue(
                any(
                    "prior evidence artifact for PROOF path escapes base directory" in detail
                    for detail in result["failures"]
                ),
                result["failures"],
            )


class GateReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.report = gate.run_g4(REPO_ROOT)
        cls.marker = gate.format_marker(cls.report)

    def test_default_gate_is_incomplete_with_explicit_blockers(self) -> None:
        self.assertEqual(self.report["task"], "G4")
        self.assertEqual(self.report["status"], "incomplete")
        self.assertFalse(self.report["complete"])
        self.assertEqual(self.report["failures"], [])
        for name, value in self.report["software_checks"].items():
            self.assertNotEqual(value, "fail", name)
        blocker_ids = {blocker["id"] for blocker in self.report["blockers"]}
        for expected in (
            "SELF_HOST",
            "AUXOS_NATIVE_REBUILD",
            "CLEAN_MACHINE",
            "PHYSICAL_MACHINE",
            "PRIOR_GATES_INCOMPLETE",
            "PRIOR_GATES_RERUN_MISSING",
            "ISOLATED_UNSIGNED_BUILD_COMPARE",
            "BOOT_RESULT_SOFTWARE_ONLY",
        ):
            self.assertIn(expected, blocker_ids)
        self.assertEqual(
            self.report["unsigned_payloads"]["acceptance"], "manifest_digests_only"
        )
        self.assertTrue(self.report["proof_scope"]["published"])
        self.assertTrue(
            self.report["activation_rehearsal"]["acknowledged_data_intact"]
        )
        self.assertEqual(
            self.report["declared_configs"]["results"]["self-host-auxos"]["status"],
            "blocked",
        )
        for token in (
            "G4_DRILL status=incomplete self_host=blocked",
            "auxos_native_rebuild=blocked",
            "clean_machine=blocked",
            "physical_machine=blocked",
            "unsigned_payloads=manifest_digests_match",
            "unsigned_build_compare=unavailable",
            "proof_scope=published",
            "activation_interruption=software_rehearsed_ok",
            "acknowledged_data_intact=1",
            "failures=0",
            "transcript_sha256=",
        ):
            self.assertIn(token, self.marker)

    def test_report_is_deterministic(self) -> None:
        second = gate.run_g4(REPO_ROOT)
        self.assertEqual(self.report, second)
        self.assertEqual(self.marker, gate.format_marker(second))
        self.assertRegex(self.report["transcript_sha256"], r"^[0-9a-f]{64}$")

    def test_isolated_build_comparison_does_not_clear_blockers(self) -> None:
        files = {
            "boot/kernel.image": b"\x7fAUXOS" + bytes(range(32)),
            "manifest.json": b'{"schema":1}\n',
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            build_a = root / "isolated-a"
            build_b = root / "isolated-b-longer-name"
            _write_build(build_a, files)
            _write_build(build_b, files)
            report = gate.run_g4(REPO_ROOT, build_a=build_a, build_b=build_b)
            self.assertEqual(report["status"], "incomplete")
            self.assertEqual(report["failures"], [])
            self.assertEqual(
                report["unsigned_payloads"]["isolated_build_compare"]["status"],
                "pass",
            )
            self.assertEqual(
                report["unsigned_payloads"]["acceptance"], "byte_identical"
            )
            marker = gate.format_marker(report)
            self.assertIn("G4_DRILL status=incomplete", marker)
            self.assertIn("self_host=blocked", marker)
            self.assertIn("unsigned_payloads=byte_identical", marker)
            self.assertIn("unsigned_build_compare=byte_identical", marker)
            self.assertNotIn(
                "ISOLATED_UNSIGNED_BUILD_COMPARE",
                {blocker["id"] for blocker in report["blockers"]},
            )

    def test_cli_reports_incomplete_and_writes_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            out_dir = Path(temporary) / "g4-out"
            result = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(G4_DIR / "run_g4.py"),
                    "--out-dir",
                    str(out_dir),
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stderr, "")
            lines = result.stdout.strip().splitlines()
            self.assertEqual(len(lines), 1)
            marker_line = lines[0]
            self.assertTrue(
                marker_line.startswith("G4_DRILL status=incomplete self_host=blocked")
            )
            report = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "incomplete")
            self.assertEqual(gate.format_marker(report), marker_line)
            proof_markdown = (out_dir / "proof-scope.md").read_text(encoding="utf-8")
            self.assertIn("# AuxOS G4 — Published Proof Scope", proof_markdown)
            self.assertIn("concurrent_transfer_weak_memory_refinement", proof_markdown)
            self.assertIn("Status: pass", proof_markdown)


if __name__ == "__main__":
    unittest.main()
