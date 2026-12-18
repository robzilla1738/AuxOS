"""Contract tests for the COMPILER drill marker, blockers, and fixture workspace helpers."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

TESTS_DIR = Path(__file__).resolve().parent
BOOTSTRAP_DIR = TESTS_DIR.parent
sys.path.insert(0, str(BOOTSTRAP_DIR))

import drill  # noqa: E402


class DrillContractTests(unittest.TestCase):
    def test_marker_is_partial_and_lists_exact_blockers(self) -> None:
        checks = {key: True for key in drill.DRILL_CHECK_KEYS}
        marker = drill.format_drill_marker(checks, tool_count=9)
        self.assertTrue(marker.startswith("COMPILER_DRILL status=partial "))
        self.assertIn("pinned_host_tools=9", marker)
        for key in drill.DRILL_CHECK_KEYS:
            self.assertIn(f"{key}=pass", marker)
        self.assertIn("successor_self_host=blocked", marker)
        self.assertIn("auxos_rebuild_by_successor=blocked", marker)
        self.assertTrue(
            marker.endswith("missing=" + ",".join(drill.MISSING_BLOCKER_IDS)), marker
        )
        failed = drill.format_drill_marker(
            {**checks, "trust_chain": False}, tool_count=9
        )
        self.assertIn("trust_chain=fail", failed)
        self.assertIn("status=partial", failed)

    def test_blockers_are_unique_documented_and_do_not_claim_self_host(self) -> None:
        ids = [item["id"] for item in drill.SELF_HOST_BLOCKERS]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(tuple(ids), drill.MISSING_BLOCKER_IDS)
        self.assertGreaterEqual(len(ids), 5)
        for item in drill.SELF_HOST_BLOCKERS:
            self.assertTrue(item["detail"].strip())

        blockers_text = (BOOTSTRAP_DIR / "BLOCKERS.md").read_text(encoding="utf-8")
        for blocker_id in ids:
            self.assertIn(blocker_id, blockers_text)
        self.assertIn("successor_self_host=blocked", blockers_text)
        self.assertIn("not claimed", blockers_text.lower())

        readme_text = (BOOTSTRAP_DIR / "README.md").read_text(encoding="utf-8")
        lowered = readme_text.lower()
        self.assertIn("COMPILER_DRILL status=partial", readme_text)
        self.assertIn("successor_self_host=blocked", readme_text)
        self.assertIn("bootstrap assumptions", lowered)
        self.assertIn("collection and verification procedure", lowered)
        self.assertIn("removal plan", lowered)
        self.assertIn("blockers", lowered)

    def test_fixture_workspace_rewrites_members_and_keeps_pinned_sections(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-drill-workspace-test-") as tmp:
            root = Path(tmp)
            (root / "build" / "fixture" / "src").mkdir(parents=True)
            (root / "Cargo.toml").write_text(
                "[workspace]\n"
                'resolver = "2"\n'
                'members = ["stale-a", "stale-b"]\n'
                'exclude = ["stale-c"]\n\n'
                "[workspace.package]\n"
                'version = "0.4.0"\n'
                'edition = "2021"\n'
                'license = "Apache-2.0 OR MIT"\n'
                "publish = false\n\n"
                "[workspace.lints.rust]\n"
                'unsafe_op_in_unsafe_fn = "deny"\n\n'
                "[workspace.lints.clippy]\n"
                'unwrap_used = "deny"\n\n'
                "[profile.release]\n"
                "opt-level = 3\n"
                "incremental = false\n",
                encoding="utf-8",
            )
            (root / "Cargo.lock").write_text("version = 4\n", encoding="utf-8")
            (root / "build" / "fixture" / "Cargo.toml").write_text(
                "[package]\nname = \"auxos-base-fixture\"\nversion.workspace = true\n",
                encoding="utf-8",
            )
            (root / "build" / "fixture" / "src" / "lib.rs").write_text(
                "pub const X: u32 = 1;\n", encoding="utf-8"
            )
            (root / "build" / "fixture" / "src" / "main.rs").write_text(
                "fn main() {}\n", encoding="utf-8"
            )
            manifest = drill.fixture_workspace_manifest(root)
            self.assertIn('members = ["fixture"]', manifest)
            self.assertNotIn("stale", manifest)
            self.assertIn('[workspace.package]', manifest)
            self.assertIn('[workspace.lints.rust]', manifest)
            self.assertIn('[workspace.lints.clippy]', manifest)
            self.assertIn('[profile.release]', manifest)
            self.assertEqual(drill._workspace_package_version(manifest), "0.4.0")

            dest = root / "clean-checkout"
            pins = {"reproducibility": {"fixture_package": "auxos-base-fixture"}}
            hashes = drill.prepare_fixture_workspace(root, pins, dest)
            self.assertEqual(len(hashes), 5)
            for digest in hashes.values():
                self.assertRegex(digest, r"^[0-9a-f]{64}$")
            lock = (dest / "Cargo.lock").read_text(encoding="utf-8")
            self.assertIn("version = 4", lock)
            self.assertIn('name = "auxos-base-fixture"', lock)
            self.assertEqual(lock.count("[[package]]"), 1)
            self.assertTrue((dest / "fixture" / "src" / "main.rs").is_file())

    def test_rustflags_placeholder_expansion_fails_on_unexpanded_placeholder(self) -> None:
        flags = drill.expand_rustflags(
            [
                "--remap-path-prefix={src}=/auxos-src",
                "-C",
                "linker={cc_binary}",
            ],
            {"src": "/tmp/build/src", "cc_binary": "/usr/bin/cc"},
        )
        self.assertEqual(
            flags,
            [
                "--remap-path-prefix=/tmp/build/src=/auxos-src",
                "-C",
                "linker=/usr/bin/cc",
            ],
        )
        with self.assertRaisesRegex(drill.DrillError, "unexpanded rustflags placeholder"):
            drill.expand_rustflags(
                ["--remap-path-prefix={missing}=/auxos-src"], {"src": "/tmp"}
            )
        with self.assertRaisesRegex(drill.DrillError, "unexpanded rustflags placeholder"):
            drill.expand_rustflags(["--flag={UPPER}"], {"src": "/tmp"})


if __name__ == "__main__":
    unittest.main()
