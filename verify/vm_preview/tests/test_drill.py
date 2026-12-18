#!/usr/bin/env python3
"""Unit tests for the pure helpers in verify/vm_preview/drill.py."""

from __future__ import annotations

import hashlib
import inspect
import struct
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

DRILL_DIR = Path(__file__).resolve().parents[1]
if str(DRILL_DIR) not in sys.path:
    sys.path.insert(0, str(DRILL_DIR))

import drill  # noqa: E402


def make_ppm(width: int, height: int, pixels: bytes) -> bytes:
    return f"P6\n{width} {height}\n255\n".encode("ascii") + pixels


class ParsePpmTests(unittest.TestCase):
    def test_valid_p6_two_colors(self) -> None:
        pixels = b"\xff\x00\x00" * 6 + b"\x00\x00\xff" * 6  # 4x3: top? 12 pixels
        ppm = make_ppm(4, 3, pixels)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "shot.ppm"
            path.write_bytes(ppm)
            data = path.read_bytes()
        width, height, parsed = drill.parse_ppm(data)
        self.assertEqual((width, height), (4, 3))
        self.assertEqual(parsed, pixels)
        self.assertEqual(len(parsed), 4 * 3 * 3)

    def test_invalid_magic(self) -> None:
        data = b"P3\n2 2\n255\n" + b"\x00" * 12
        with self.assertRaises(drill.PreviewError):
            drill.parse_ppm(data)

    def test_missing_header_sections(self) -> None:
        with self.assertRaises(drill.PreviewError):
            drill.parse_ppm(b"P6\n4 3\n")

    def test_invalid_bit_depth(self) -> None:
        data = b"P6\n4 3\n128\n" + b"\x00" * (4 * 3 * 3)
        with self.assertRaises(drill.PreviewError):
            drill.parse_ppm(data)

    def test_pixel_byte_count_mismatch(self) -> None:
        data = make_ppm(4, 3, b"\x00" * (4 * 3 * 3 - 1))
        with self.assertRaises(drill.PreviewError):
            drill.parse_ppm(data)
        too_big = make_ppm(4, 3, b"\x00" * (4 * 3 * 3 + 1))
        with self.assertRaises(drill.PreviewError):
            drill.parse_ppm(too_big)


class PixelStatsTests(unittest.TestCase):
    def test_counts_and_non_background(self) -> None:
        # 16x16 image: 12 black rows then 4 white rows. The sampler steps every
        # 48 bytes (one row of 16 RGB pixels), so it sees 12 black + 4 white.
        black = b"\x00\x00\x00" * 16
        white = b"\xff\xff\xff" * 16
        pixels = black * 12 + white * 4
        stats = drill.pixel_stats(pixels)
        self.assertEqual(set(stats), {
            "sample_count", "sampled_non_background", "distinct_sampled_colors",
        })
        self.assertEqual(stats["sample_count"], len(pixels[::3 * 16]))
        self.assertGreater(stats["sample_count"], 0)
        self.assertEqual(stats["sampled_non_background"], 4)
        self.assertEqual(stats["distinct_sampled_colors"], 2)
        self.assertLess(stats["sampled_non_background"], stats["sample_count"])

    def test_empty_pixels(self) -> None:
        stats = drill.pixel_stats(b"")
        self.assertEqual(stats["sample_count"], 0)
        self.assertEqual(stats["sampled_non_background"], 0)
        self.assertEqual(stats["distinct_sampled_colors"], 0)


class PpmToPngTests(unittest.TestCase):
    def test_png_signature_and_ihdr(self) -> None:
        width, height = 4, 3
        pixels = b"\x10\x20\x30" * 6 + b"\x40\x50\x60" * 6
        png = drill.ppm_to_png(make_ppm(width, height, pixels))
        self.assertEqual(png[:8], b"\x89PNG\r\n\x1a\n")
        self.assertEqual(png[12:16], b"IHDR")
        length, tag = struct.unpack(">I4s", png[8:16])
        self.assertEqual((length, tag), (13, b"IHDR"))
        ihdr = struct.unpack(">IIBBBBB", png[16:29])
        self.assertEqual(ihdr[:2], (width, height))
        self.assertEqual(ihdr[2], 8)  # bit depth
        self.assertEqual(ihdr[3], 2)  # RGB color type

    def test_chunk_crcs_and_round_trip_raw(self) -> None:
        width, height = 4, 3
        pixels = b"\x01\x02\x03" * 12
        png = drill.ppm_to_png(make_ppm(width, height, pixels))
        offset = 8
        chunks: list[tuple[bytes, bytes]] = []
        while offset < len(png):
            length = struct.unpack(">I", png[offset:offset + 4])[0]
            tag = png[offset + 4:offset + 8]
            payload = png[offset + 8:offset + 8 + length]
            crc = struct.unpack(">I", png[offset + 8 + length:offset + 12 + length])[0]
            self.assertEqual(crc, zlib.crc32(tag + payload) & 0xFFFFFFFF)
            chunks.append((tag, payload))
            offset += 12 + length
        self.assertEqual([tag for tag, _ in chunks], [b"IHDR", b"IDAT", b"IEND"])
        raw = zlib.decompress(chunks[1][1])
        expected = b"".join(
            b"\x00" + pixels[y * width * 3:(y + 1) * width * 3]
            for y in range(height)
        )
        self.assertEqual(raw, expected)

    def test_invalid_ppm_raises(self) -> None:
        with self.assertRaises(drill.PreviewError):
            drill.ppm_to_png(b"P3\n1 1\n255\n\x00\x00\x00")


class PreviewErrorTests(unittest.TestCase):
    def test_is_runtime_error(self) -> None:
        self.assertTrue(issubclass(drill.PreviewError, RuntimeError))
        err = drill.PreviewError("boom")
        self.assertIsInstance(err, RuntimeError)
        self.assertEqual(str(err), "boom")

    def test_check_raises_with_message(self) -> None:
        self.assertIsNone(drill.check(True, "unused"))
        with self.assertRaises(drill.PreviewError) as ctx:
            drill.check(False, "failed check")
        self.assertEqual(str(ctx.exception), "failed check")


class TerminalMarkerTests(unittest.TestCase):
    def test_write_marker_uses_digests_not_plaintext(self) -> None:
        output = b"wrote 10 bytes to hello"
        marker = drill.terminal_marker("write", output)
        digest = hashlib.sha256(output).hexdigest()
        self.assertEqual(
            marker,
            "AUXOS_VM_TERMINAL status=ok op=write output_len=23 "
            f"output_sha256={digest} first_len=23 first_sha256={digest}",
        )
        self.assertNotIn("command=", marker)
        self.assertNotIn("first=wrote", marker)
        self.assertNotIn("hello", marker)

    def test_cat_marker_exact(self) -> None:
        marker = drill.terminal_marker("cat", b"helloauxos")
        digest = hashlib.sha256(b"helloauxos").hexdigest()
        self.assertEqual(
            marker,
            "AUXOS_VM_TERMINAL status=ok op=cat output_len=10 "
            f"output_sha256={digest} first_len=10 first_sha256={digest}",
        )

    def test_multiline_first_line_digest(self) -> None:
        marker = drill.terminal_marker("cat", b"# Draft\n\nbody")
        expected = hashlib.sha256(b"# Draft").hexdigest()
        self.assertIn("first_len=7 ", marker)
        self.assertIn(f"first_sha256={expected}", marker)
        self.assertEqual(
            drill.sha256_hex(b"# Draft"),
            "2f8aa1f6d9602d7214a36d962d142cffa28dd28a8adf24bcf5c4589db06d52ff",
        )


class EntropyMarkerTests(unittest.TestCase):
    def test_accepts_hardware_sources(self) -> None:
        for source in ("virtio-rng", "rdrand"):
            with self.subTest(source=source):
                drill.check_entropy_marker(
                    "AUXOS_VM_ENTROPY status=ready "
                    f"source={source} rdrand=0 virtio_rng=1\n"
                )

    def test_rejects_timer_fallback_and_missing(self) -> None:
        for text in (
            "AUXOS_VM_ENTROPY status=ready source=timer-fallback rdrand=0 virtio_rng=0\n",
            "AUXOS_VM_ENTROPY status=ready source=other\n",
            "boot log without entropy marker\n",
        ):
            with self.subTest(text=text):
                with self.assertRaises(drill.PreviewError):
                    drill.check_entropy_marker(text)

    def test_virtio_rng_device_is_addr_pinned(self) -> None:
        source = inspect.getsource(drill.BootSession.__init__)
        self.assertIn("virtio-rng-pci,addr=0x4", source)


class KeyMarkersTests(unittest.TestCase):
    def test_expected_key_sequence(self) -> None:
        self.assertEqual(
            [key for key, _ in drill.KEY_MARKERS],
            ["tab", "ret", "r", "tab", "ret"],
        )

    def test_expected_state_fragments(self) -> None:
        self.assertEqual(
            [fragment for _, fragment in drill.KEY_MARKERS],
            [
                "app=Grant windows=4 focus=0 grant=GRANTED grant_focus=1 reads_ok=0 reads_denied=0 counter=0",
                "app=Grant windows=4 focus=0 grant=GRANTED grant_focus=1 reads_ok=0 reads_denied=0 counter=1",
                "app=Grant windows=4 focus=0 grant=REVOKED grant_focus=1 reads_ok=0 reads_denied=0 counter=1",
                "app=Grant windows=4 focus=0 grant=REVOKED grant_focus=0 reads_ok=0 reads_denied=0 counter=1",
                "app=Grant windows=4 focus=0 grant=REVOKED grant_focus=0 reads_ok=0 reads_denied=1 counter=1",
            ],
        )



class SnapshotMarkerTests(unittest.TestCase):
    def test_parse_snapshot_saved_marker(self) -> None:
        line = "AUXOS_VM_SNAPSHOT status=saved name=s1 bytes=260 chunks=1"
        self.assertEqual(drill.parse_snapshot_saved(line), ("s1", 260, 1))
        self.assertIsNone(drill.parse_snapshot_saved("AUXOS_VM_SNAPSHOT status=deleted name=s1"))
        self.assertIsNone(drill.parse_snapshot_saved("AUXOS_VM_SNAPSHOT status=saved name=S1 bytes=1 chunks=1"))

    def test_snapshot_saved_output_matches_terminal_marker(self) -> None:
        output = drill.snapshot_saved_output("s1", 260, 1)
        self.assertEqual(output, b"snapshot saved: name=s1 bytes=260 chunks=1")
        marker = drill.terminal_marker("snap", output)
        self.assertIn("op=snap", marker)
        self.assertNotIn("s1", marker)
        self.assertNotIn("snapshot", marker)

    def test_parse_snapshot_restored_marker(self) -> None:
        line = "AUXOS_VM_SNAPSHOT status=restored name=s1 files=3"
        self.assertEqual(drill.parse_snapshot_restored(line), ("s1", 3))
        self.assertIsNone(drill.parse_snapshot_restored("AUXOS_VM_SNAPSHOT status=rejected name=s1"))
        self.assertEqual(
            drill.terminal_marker("snap", drill.SNAPSHOT_RESTORE_OUTPUT),
            drill.terminal_marker("snap", b"restore proposed; awaiting approval"),
        )

    def test_snapshot_typing_uses_supported_keys(self) -> None:
        self.assertEqual(
            drill.keys_for_text("snap save s1"),
            ["s", "n", "a", "p", "spc", "s", "a", "v", "e", "spc", "s", "1"],
        )
        self.assertEqual(
            drill.keys_for_text("snap restore s1"),
            list("snap") + ["spc"] + list("restore") + ["spc"] + ["s", "1"],
        )


class AuditMarkerTests(unittest.TestCase):
    def test_parse_audit_loaded_marker_uses_last_occurrence(self) -> None:
        text = (
            "AUXOS_VM_AUDIT status=loaded entries=0 discarded=0\n"
            "AUXOS_VM_AUDIT status=loaded entries=12 discarded=1\n"
        )
        self.assertEqual(drill.parse_audit_loaded_marker(text), (12, 1))
        self.assertIsNone(drill.parse_audit_loaded_marker("boot log without audit\n"))
        self.assertIsNone(
            drill.parse_audit_loaded_marker("AUXOS_VM_AUDIT status=corrupt entries=0 discarded=0\n")
        )


if __name__ == "__main__":
    unittest.main()
