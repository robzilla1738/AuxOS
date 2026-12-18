#!/usr/bin/env python3
"""Unit tests for the UI helper surface in verify/vm_preview/drill.py."""

from __future__ import annotations

import contextlib
import inspect
import io
import sys
import tempfile
import unittest
from pathlib import Path

DRILL_DIR = Path(__file__).resolve().parents[1]
if str(DRILL_DIR) not in sys.path:
    sys.path.insert(0, str(DRILL_DIR))

import drill  # noqa: E402


class KeysForTextTests(unittest.TestCase):
    def test_mixed_alnum_space_dot_minus(self) -> None:
        self.assertEqual(
            drill.keys_for_text("A1 b.c-d"),
            ["a", "1", "spc", "b", "dot", "c", "minus", "d"],
        )

    def test_empty_text(self) -> None:
        self.assertEqual(drill.keys_for_text(""), [])

    def test_uppercase_lowercased(self) -> None:
        self.assertEqual(drill.keys_for_text("HELLO World"), list("hello") + ["spc"] + list("world"))

    def test_unsupported_characters_rejected(self) -> None:
        for bad in ("!", "/", "_", "\n", "\t", ":", "~", "@"):
            with self.subTest(bad=bad):
                with self.assertRaises(drill.PreviewError):
                    drill.keys_for_text(f"a{bad}b")

    def test_marker_sequence_typing(self) -> None:
        self.assertEqual(
            drill.keys_for_text("write hello helloauxos"),
            list("write") + ["spc"] + list("hello") + ["spc"] + list("helloauxos"),
        )
        self.assertEqual(
            drill.keys_for_text("cat hello"),
            list("cat") + ["spc"] + list("hello"),
        )


class KeyMarkersExactTests(unittest.TestCase):
    def test_exact_grant_sequence(self) -> None:
        self.assertEqual(
            drill.KEY_MARKERS,
            (
                ("tab", "app=Grant windows=4 focus=0 grant=GRANTED grant_focus=1 reads_ok=0 reads_denied=0 counter=0"),
                ("ret", "app=Grant windows=4 focus=0 grant=GRANTED grant_focus=1 reads_ok=0 reads_denied=0 counter=1"),
                ("r", "app=Grant windows=4 focus=0 grant=REVOKED grant_focus=1 reads_ok=0 reads_denied=0 counter=1"),
                ("tab", "app=Grant windows=4 focus=0 grant=REVOKED grant_focus=0 reads_ok=0 reads_denied=0 counter=1"),
                ("ret", "app=Grant windows=4 focus=0 grant=REVOKED grant_focus=0 reads_ok=0 reads_denied=1 counter=1"),
            ),
        )


class SerialAndLineCountTests(unittest.TestCase):
    def test_line_count_missing_file_is_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing.log"
            self.assertEqual(drill.line_count(missing), 0)
            self.assertEqual(drill.serial_text(missing), "")

    def test_line_count_and_serial_text_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "serial.log"
            path.write_text("line one\nline two\n\nlast", encoding="utf-8")
            self.assertEqual(drill.serial_text(path), "line one\nline two\n\nlast")
            self.assertEqual(drill.line_count(path), 4)

    def test_serial_text_replaces_invalid_utf8(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "serial.log"
            path.write_bytes(b"ok \xff bad\n")
            text = drill.serial_text(path)
            self.assertIn("ok ", text)
            self.assertIn("\ufffd", text)
            self.assertEqual(drill.line_count(path), 1)


class LockConstantsTests(unittest.TestCase):
    def test_lock_markers_and_passphrases(self) -> None:
        self.assertEqual(drill.LOCK_SETUP_MARKER, "AUXOS_VM_LOCK status=locked mode=setup")
        self.assertEqual(drill.LOCK_UNLOCK_MARKER, "AUXOS_VM_LOCK status=locked mode=unlock")
        self.assertEqual(drill.SETUP_PASSPHRASE, "auxostest")
        self.assertEqual(drill.WRONG_PASSPHRASE, "wrongpass")
        self.assertGreaterEqual(len(drill.SETUP_PASSPHRASE), 8)
        self.assertEqual(
            drill.keys_for_text(drill.SETUP_PASSPHRASE), list(drill.SETUP_PASSPHRASE)
        )
        self.assertEqual(
            drill.keys_for_text(drill.WRONG_PASSPHRASE), list(drill.WRONG_PASSPHRASE)
        )


class PlaintextCanaryTests(unittest.TestCase):
    def test_detects_canary_across_scan_chunk_boundary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "disk.img"
            prefix = b"\x00" * (4 * 1024 * 1024 - 4)
            path.write_bytes(prefix + b"helloauxos" + b"\x00" * 32)
            self.assertEqual(drill.scan_plaintext_canaries(path), ["helloauxos"])

    def test_reports_all_absent_canaries_on_ciphertext_only_image(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "disk.img"
            path.write_bytes(b"\x00" * 1024 + b"\x91\xa2# Dra" + b"0" * 64 + b"hello" + b"auxo")
            self.assertEqual(drill.scan_plaintext_canaries(path), [])

    def test_reports_both_canaries_sorted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "disk.img"
            path.write_bytes(b"\x00# Draft\n\n## ideas.md\x00helloauxos\n")
            self.assertEqual(
                drill.scan_plaintext_canaries(path),
                ["# Draft\n\n## ideas.md", "helloauxos"],
            )

    def test_bare_draft_heading_alone_is_not_a_canary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "disk.img"
            path.write_bytes(b"# Draft\n")
            self.assertEqual(drill.scan_plaintext_canaries(path), [])


class DefaultsAndModesTests(unittest.TestCase):
    def test_constants_exist(self) -> None:
        self.assertTrue(drill.DEFAULT_QEMU)
        self.assertTrue(drill.DEFAULT_CODE)
        self.assertTrue(drill.DEFAULT_VARS)
        self.assertEqual(
            drill.READY_MARKER,
            "AUXOS_VM_DESKTOP status=ready mode=interactive",
        )
        self.assertEqual(drill.REPO_ROOT, Path(drill.__file__).resolve().parents[2])

    def test_drive_image_default_timeout(self) -> None:
        params = inspect.signature(drill.drive_image).parameters
        self.assertEqual(params["timeout"].default, 60.0)
        self.assertEqual(params["mode"].kind, inspect.Parameter.KEYWORD_ONLY)
        self.assertEqual(params["inject_keys"].default, True)
        self.assertEqual(params["kvm"].default, False)

    def test_main_rejects_unknown_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / "image.img"
            image.write_bytes(b"")
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    drill.main(["--image", str(image), "--mode", "bogus"])
            self.assertEqual(ctx.exception.code, 2)

    def test_main_help_lists_modes(self) -> None:
        source = inspect.getsource(drill.main)
        self.assertIn('choices=("raw", "iso")', source)
        self.assertIn('default=60.0', source)


if __name__ == "__main__":
    unittest.main()
