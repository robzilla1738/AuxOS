"""Deterministic unit tests for artifact manifests and unsigned artifact comparison."""

from __future__ import annotations

import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

TESTS_DIR = Path(__file__).resolve().parent
BOOTSTRAP_DIR = TESTS_DIR.parent
sys.path.insert(0, str(BOOTSTRAP_DIR))

import artifacts  # noqa: E402


def macho_binary(*, code_signature: bool = False, uuid: bool = False) -> bytes:
    commands = []
    if uuid:
        commands.append(struct.pack("<II", 0x1B, 24) + bytes(range(16)))
    if code_signature:
        commands.append(struct.pack("<IIII", 0x1D, 16, 0, 0))
    payload = b"".join(commands)
    header = struct.pack(
        "<IiiIIIII",
        0xFEEDFACF,
        0x0100000C,
        0,
        2,
        len(commands),
        len(payload),
        0,
        0,
    )
    return header + payload


def pe_binary(*, signed: bool = False) -> bytes:
    optional_size = 240
    data = bytearray(0x40 + 4 + 20 + optional_size)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x40)
    data[0x40:0x44] = b"PE\0\0"
    coff = 0x44
    struct.pack_into("<H", data, coff + 16, optional_size)
    opt = coff + 20
    struct.pack_into("<H", data, opt, 0x20B)
    struct.pack_into("<I", data, opt + 108, 16)
    if signed:
        struct.pack_into("<II", data, opt + 112 + 4 * 8, 0x200, 0x100)
    return bytes(data)


def elf_binary() -> bytes:
    return b"\x7fELF\x02\x01" + b"\x00" * 58


class ArtifactClassificationTests(unittest.TestCase):
    def test_macho_unsigned_signed_and_uuid_classification(self) -> None:
        clean = artifacts.classify_artifact(macho_binary(), label="clean")
        self.assertEqual(clean["format"], "macho")
        self.assertEqual(clean["bits"], 64)
        self.assertEqual(clean["endian"], "little")
        self.assertEqual(clean["code_signature"], "none")
        self.assertFalse(clean["signed"])
        self.assertFalse(clean["has_uuid"])

        signed = artifacts.classify_artifact(macho_binary(code_signature=True), label="signed")
        self.assertTrue(signed["signed"])
        self.assertEqual(signed["code_signature"], "lc_code_signature")

        with_uuid = artifacts.classify_artifact(macho_binary(uuid=True), label="uuid")
        self.assertFalse(with_uuid["signed"])
        self.assertTrue(with_uuid["has_uuid"])

        with self.assertRaises(artifacts.ArtifactError):
            artifacts.classify_artifact(b"\xcf\xfa\xed\xfe\x00\x00", label="truncated")

    def test_pe_elf_raw_classification(self) -> None:
        unsigned_pe = artifacts.classify_artifact(pe_binary(), label="pe")
        self.assertEqual(unsigned_pe["format"], "pe")
        self.assertEqual(unsigned_pe["bits"], 64)
        self.assertFalse(unsigned_pe["signed"])
        self.assertEqual(unsigned_pe["code_signature"], "none")

        signed_pe = artifacts.classify_artifact(pe_binary(signed=True), label="pe-signed")
        self.assertTrue(signed_pe["signed"])
        self.assertEqual(signed_pe["code_signature"], "authenticode")

        elf = artifacts.classify_artifact(elf_binary(), label="elf")
        self.assertEqual(elf["format"], "elf")
        self.assertEqual(elf["bits"], 64)
        self.assertEqual(elf["endian"], "little")
        self.assertFalse(elf["signed"])

        raw = artifacts.classify_artifact(b"successor bytecode data", label="raw")
        self.assertEqual(raw["format"], "raw")
        self.assertEqual(raw["code_signature"], "not_applicable")
        self.assertFalse(raw["signed"])
        self.assertIsNone(raw["has_uuid"])

        dos_without_pe = artifacts.classify_artifact(b"MZ" + b"\x00" * 80, label="dos")
        self.assertEqual(dos_without_pe["format"], "raw")


class ArtifactManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="auxos-artifacts-test-")
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)

    def write_tree(self, name: str, files: dict[str, bytes]) -> Path:
        root = self.work / name
        root.mkdir(parents=True)
        for relative, data in files.items():
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        return root

    def test_manifest_is_deterministic_and_detects_changes(self) -> None:
        left = self.write_tree(
            "left",
            {"bin/app": macho_binary(), "share/notes.txt": b"deterministic\n"},
        )
        manifest_one = artifacts.build_artifact_manifest(left)
        manifest_two = artifacts.build_artifact_manifest(left)
        self.assertEqual(manifest_one, manifest_two)
        self.assertEqual(
            artifacts.canonical_json(manifest_one), artifacts.canonical_json(manifest_two)
        )
        self.assertEqual(manifest_one["file_count"], 2)
        self.assertEqual(
            manifest_one["total_size_bytes"],
            len(macho_binary()) + len(b"deterministic\n"),
        )
        artifacts.validate_artifact_manifest(manifest_one)
        self.assertEqual(manifest_one["files"]["bin/app"]["format"], "macho")
        self.assertFalse(manifest_one["files"]["bin/app"]["signed"])
        self.assertEqual(manifest_one["files"]["share/notes.txt"]["format"], "raw")

        (left / "share/notes.txt").write_bytes(b"deterministic!\n")
        changed = artifacts.build_artifact_manifest(left)
        self.assertNotEqual(manifest_one["tree_digest"], changed["tree_digest"])
        self.assertNotEqual(
            manifest_one["files"]["share/notes.txt"]["sha256"],
            changed["files"]["share/notes.txt"]["sha256"],
        )

    def test_manifest_rejects_symlinks_and_tampered_digest(self) -> None:
        root = self.write_tree("linked", {"target.bin": macho_binary()})
        (root / "link.bin").symlink_to(root / "target.bin")
        with self.assertRaisesRegex(artifacts.ArtifactError, "symlink not allowed"):
            artifacts.build_artifact_manifest(root)
        (root / "link.bin").unlink()

        manifest = artifacts.build_artifact_manifest(root)
        manifest["files"]["target.bin"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(artifacts.ArtifactError, "tree_digest"):
            artifacts.validate_artifact_manifest(manifest)

    def test_identical_unsigned_comparison_passes(self) -> None:
        files = {"bin/app": macho_binary(), "data/blob.bin": b"payload"}
        left = self.write_tree("left-identical", files)
        right = self.write_tree("right-identical", files)
        report = artifacts.compare_artifact_dirs(left, right)
        self.assertTrue(report["byte_identical"])
        self.assertTrue(report["tree_digest_equal"])
        self.assertTrue(report["direct_byte_identical"])
        self.assertTrue(report["all_unsigned"])
        self.assertTrue(report["no_macho_uuid"])
        self.assertEqual(report["missing_in_a"], [])
        self.assertEqual(report["missing_in_b"], [])
        self.assertEqual(report["mismatches"], [])
        artifacts.enforce_artifact_contract(report)
        self.assertEqual(
            report["manifest_a"]["files"]["bin/app"]["sha256"],
            report["manifest_b"]["files"]["bin/app"]["sha256"],
        )

    def test_mismatch_missing_extra_and_signed_artifacts_fail_closed(self) -> None:
        left = self.write_tree("left-base", {"bin/app": macho_binary(), "only-left.txt": b"a"})
        right_changed = self.write_tree(
            "right-changed",
            {"bin/app": macho_binary() + b"\x00", "only-left.txt": b"a"},
        )
        changed = artifacts.compare_artifact_dirs(left, right_changed)
        self.assertFalse(changed["byte_identical"])
        self.assertEqual([item["path"] for item in changed["mismatches"]], ["bin/app"])
        with self.assertRaisesRegex(artifacts.ArtifactError, "artifact byte comparison failed"):
            artifacts.enforce_artifact_contract(changed)

        right_extra = self.write_tree(
            "right-extra",
            {"bin/app": macho_binary(), "only-left.txt": b"a", "extra.txt": b"b"},
        )
        extra = artifacts.compare_artifact_dirs(left, right_extra)
        self.assertEqual(extra["missing_in_a"], ["extra.txt"])
        self.assertFalse(extra["byte_identical"])
        with self.assertRaises(artifacts.ArtifactError):
            artifacts.enforce_artifact_contract(extra)

        right_missing = self.write_tree("right-missing", {"bin/app": macho_binary()})
        missing = artifacts.compare_artifact_dirs(left, right_missing)
        self.assertEqual(missing["missing_in_b"], ["only-left.txt"])
        with self.assertRaises(artifacts.ArtifactError):
            artifacts.enforce_artifact_contract(missing)

        signed_left = self.write_tree(
            "signed-left", {"bin/app": macho_binary(code_signature=True)}
        )
        signed_right = self.write_tree(
            "signed-right", {"bin/app": macho_binary(code_signature=True)}
        )
        signed = artifacts.compare_artifact_dirs(signed_left, signed_right)
        self.assertTrue(signed["byte_identical"])
        self.assertFalse(signed["all_unsigned"])
        self.assertEqual(signed["signed_artifacts"], ["bin/app"])
        self.assertEqual(signed["signed_details"][0]["code_signature"], "lc_code_signature")
        with self.assertRaisesRegex(artifacts.ArtifactError, "signed artifacts rejected"):
            artifacts.enforce_artifact_contract(signed)
        artifacts.enforce_artifact_contract(
            signed, require_unsigned=False, require_no_uuid=False
        )

        uuid_left = self.write_tree("uuid-left", {"bin/app": macho_binary(uuid=True)})
        uuid_right = self.write_tree("uuid-right", {"bin/app": macho_binary(uuid=True)})
        uuid_report = artifacts.compare_artifact_dirs(uuid_left, uuid_right)
        self.assertTrue(uuid_report["all_unsigned"])
        self.assertFalse(uuid_report["no_macho_uuid"])
        self.assertEqual(uuid_report["macho_uuid_artifacts"], ["bin/app"])
        with self.assertRaisesRegex(artifacts.ArtifactError, "LC_UUID"):
            artifacts.enforce_artifact_contract(uuid_report)
        artifacts.enforce_artifact_contract(uuid_report, require_no_uuid=False)

    def test_manifest_comparison_rejects_malformed_manifest(self) -> None:
        left = self.write_tree("bad-left", {"app": b"data"})
        manifest = artifacts.build_artifact_manifest(left)
        bad = json.loads(json.dumps(manifest))
        bad["files"]["app"]["sha256"] = "not-a-hash"
        with self.assertRaises(artifacts.ArtifactError):
            artifacts.compare_artifact_manifests(bad, manifest)
        for field, value, expected in (
            ("schema_version", True, "schema_version"),
            ("file_count", True, "file_count"),
            ("total_size_bytes", True, "total_size_bytes"),
        ):
            with self.subTest(field=field):
                corrupted = json.loads(json.dumps(manifest))
                corrupted[field] = value
                with self.assertRaisesRegex(artifacts.ArtifactError, expected):
                    artifacts.validate_artifact_manifest(corrupted)

    def test_macho_sizeofcmds_mismatch_and_empty_artifact_dirs_fail_closed(self) -> None:
        malformed = bytearray(macho_binary(uuid=True)) + b"\x00" * 8
        struct.pack_into("<I", malformed, 20, 32)
        with self.assertRaisesRegex(artifacts.ArtifactError, "sizeofcmds"):
            artifacts.classify_artifact(bytes(malformed), label="malformed")

        left = self.work / "empty-left"
        right = self.work / "empty-right"
        left.mkdir()
        right.mkdir()
        report = artifacts.compare_artifact_dirs(left, right)
        with self.assertRaisesRegex(artifacts.ArtifactError, "no artifact files"):
            artifacts.enforce_artifact_contract(report)
        with self.assertRaises(artifacts.ArtifactError):
            artifacts.validate_artifact_manifest([])  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
