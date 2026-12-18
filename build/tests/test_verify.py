"""Positive and negative tests for AuxOS verification harness (build/verify.py)."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
VERIFY_PY = REPO_ROOT / "build" / "verify.py"
PINS_FILE = REPO_ROOT / "build" / "pins.lock.json"

sys.path.insert(0, str(REPO_ROOT / "build"))
import verify  # noqa: E402


def write_spy_executable(bin_dir: Path, name: str, marker_file: Path) -> None:
    """Install a sentinel executable that records invocation if ever reached."""
    spy = bin_dir / name
    spy.write_text(
        f"#!/bin/sh\necho invoked > {str(marker_file)!r}\nexit 99\n",
        encoding="utf-8",
    )
    spy.chmod(spy.stat().st_mode | stat.S_IXUSR)


class BaseVerificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="auxos-verify-test-")
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.out_dir = self.work / "out"
        self.base_pins = json.loads(PINS_FILE.read_text(encoding="utf-8"))

    def run_verify(
        self,
        args: list[str],
        env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        run_env = dict(os.environ if env is None else env)
        run_env["PYTHONDONTWRITEBYTECODE"] = "1"
        return subprocess.run(
            [sys.executable, "-B", str(VERIFY_PY), *args],
            cwd=REPO_ROOT,
            env=run_env,
            capture_output=True,
            text=True,
            check=False,
        )

    def assert_fails_before_cargo(
        self,
        bad_pins_path: Path,
        expected_substring: str,
        subcommand: str = "repro-build",
    ) -> None:
        spy_bin = self.work / "spy-bin"
        spy_bin.mkdir(exist_ok=True)
        marker = self.work / "cargo-was-invoked"
        if marker.exists():
            marker.unlink()
        write_spy_executable(spy_bin, "cargo", marker)

        env = dict(os.environ)
        env["PATH"] = f"{spy_bin}:{env['PATH']}"

        proc = self.run_verify(
            [subcommand, "--pins", str(bad_pins_path), "--out-dir", str(self.out_dir)],
            env=env,
        )
        self.assertNotEqual(proc.returncode, 0, f"expected failure, stdout={proc.stdout}")
        self.assertIn(expected_substring, proc.stderr)
        self.assertFalse(
            marker.exists(),
            f"cargo was invoked despite failing pin gate under {subcommand}",
        )

    def test_check_pins_succeeds_with_repo_manifest(self) -> None:
        proc = self.run_verify(["check-pins", "--out-dir", str(self.out_dir)])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["rust_host"]["release"], self.base_pins["rust_host"]["release"])
        self.assertEqual(payload["cargo_dependencies"]["external_package_count"], 0)
        self.assertTrue((self.out_dir / "check-pins.json").is_file())

    def test_missing_pin_key_fails_before_cargo_across_all_subcommands(self) -> None:
        bad = copy.deepcopy(self.base_pins)
        del bad["rust_host"]["commit_hash"]
        bad_path = self.work / "missing-key.json"
        bad_path.write_text(json.dumps(bad), encoding="utf-8")
        for subcommand in (
            "repro-build",
            "test",
            "verify-base",
            "verify-board",
            "verify-boot",
            "verify-spec",
            "verify-task",
            "verify-rune",
            "verify-vm",
            "verify-port",
            "verify-ipc",
            "verify-caps",
            "verify-smp",
            "verify-surface",
            "verify-comp",
            "verify-direct",
            "verify-shell",
            "verify-corpus",
            "verify-wasm",
            "verify-host",
            "verify-budget",
            "verify-proof",
            "verify-local",
            "verify-block",
            "verify-serv",
            "verify-keys",
            "verify-store",
            "verify-mem",
            "verify-net",
            "verify-update",
            "verify-recover",
            "verify-effect",
            "verify-audit",
            "verify-agent",
            "verify-views",
            "verify-plan",
            "verify-share",
            "verify-gpu",
            "verify-nprobe",
            "verify-npu",
            "verify-radio",
            "verify-render",
            "verify-place",
            "verify-power",
            "verify-media",
            "verify-access",
            "verify-compat",
            "verify-registry",
            "verify-patch",
            "verify-life",
            "verify-r0",
            "verify-metal",
            "verify-dma",
            "verify-io",
            "verify-move",
            "verify-pool",
            "verify-fork",
            "verify-migrate",
            "verify-compiler",
            "verify-fleet",
            "verify-desk",
            "verify-g0",
            "verify-g1",
            "verify-g2",
            "verify-g3",
            "verify-g4",
            "verify-g5",
            "verify-visual",
        ):
            self.assert_fails_before_cargo(bad_path, "pins.rust_host.commit_hash", subcommand)

    def test_empty_pin_value_fails_before_cargo(self) -> None:
        bad = copy.deepcopy(self.base_pins)
        bad["qemu"]["firmware"]["edk2_x86_64_code"]["sha256"] = "   "
        bad_path = self.work / "empty-pin.json"
        bad_path.write_text(json.dumps(bad), encoding="utf-8")
        self.assert_fails_before_cargo(bad_path, "pins.qemu.firmware.edk2_x86_64_code.sha256")

    def test_missing_pins_file_fails_before_cargo(self) -> None:
        missing = self.work / "does-not-exist.json"
        self.assert_fails_before_cargo(missing, "pins manifest not found")

    def test_tampered_file_hash_fails_before_cargo(self) -> None:
        bad = copy.deepcopy(self.base_pins)
        bad["handoff"]["graph_sha256"] = "0" * 64
        bad_path = self.work / "bad-graph-hash.json"
        bad_path.write_text(json.dumps(bad), encoding="utf-8")
        self.assert_fails_before_cargo(bad_path, "handoff pin mismatch")

    def test_mismatched_toolchain_commit_fails_before_cargo(self) -> None:
        bad = copy.deepcopy(self.base_pins)
        bad["rust_host"]["commit_hash"] = "f" * 40
        bad_path = self.work / "bad-commit.json"
        bad_path.write_text(json.dumps(bad), encoding="utf-8")
        self.assert_fails_before_cargo(bad_path, "rust_host commit_hash mismatch")

    def test_mismatched_linker_or_sdk_fails_before_cargo(self) -> None:
        for field, bad_value in (
            ("ld_project", "ld-00000.0"),
            ("cc_version", "Apple clang version 0.0.0"),
            ("sdk_version", "0.0"),
            ("sdk_build_version", "00A000"),
        ):
            bad = copy.deepcopy(self.base_pins)
            bad["darwin_linker"][field] = bad_value
            bad_path = self.work / f"bad-{field}.json"
            bad_path.write_text(json.dumps(bad), encoding="utf-8")
            self.assert_fails_before_cargo(bad_path, f"darwin_linker {field} mismatch", "repro-build")
            self.assert_fails_before_cargo(bad_path, f"darwin_linker {field} mismatch", "test")

    def test_git_source_state_rejects_non_git_dir_and_reports_head(self) -> None:
        state = verify.git_source_state(REPO_ROOT)
        self.assertEqual(len(state["revision"]), 40)
        self.assertIsInstance(state["dirty_inputs"], list)
        self.assertEqual(state["clean_inputs"], not state["dirty_inputs"])

        non_git = self.work / "not-a-repo"
        non_git.mkdir()
        with self.assertRaises(verify.VerificationError):
            verify.git_source_state(non_git)

    def test_external_crate_in_cargo_lock_is_rejected(self) -> None:
        fake_lock = self.work / "Cargo.lock"
        fake_lock.write_text(
            'version = 4\n\n[[package]]\nname = "serde"\nversion = "1.0.0"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n',
            encoding="utf-8",
        )
        lock_sha = verify.sha256_file(fake_lock)
        with self.assertRaises(verify.VerificationError) as ctx:
            verify.audit_cargo_lock(fake_lock, lock_sha, max_external=0)
        self.assertIn("external crates", str(ctx.exception))

    def test_check_graph_passes_into_isolated_out_dir(self) -> None:
        proc = self.run_verify(["check-graph", "--out-dir", str(self.out_dir)])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["empty_state"]["ready"], ["BASE"])
        self.assertTrue((self.out_dir / "check-graph.json").is_file())
        self.assertTrue((self.out_dir / "logs" / "graph-unittest.log").is_file())

    def test_verify_board_passes_into_isolated_out_dir(self) -> None:
        proc = self.run_verify(["verify-board", "--out-dir", str(self.out_dir)])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["task"], "BOARD")
        self.assertEqual(payload["status"], "passed")
        self.assertTrue(payload["artifacts"]["gaps_byte_identical"])
        self.assertEqual(len(payload["artifacts"]["gaps_json_sha256"]), 64)
        self.assertIn("verify-board", payload["command"])
        self.assertIn(str(self.out_dir), payload["command"])
        self.assertTrue((self.out_dir / "report.json").is_file())
        self.assertTrue((self.out_dir / "gaps.json").is_file())
        self.assertTrue((self.out_dir / "logs" / "board-unittest.log").is_file())
        self.assertFalse((REPO_ROOT / "platform" / "boards" / "__pycache__").exists())

    def test_missing_task_directory_fails_cleanly_for_r0_executors(self) -> None:
        empty_repo = self.work / "empty-repo"
        empty_repo.mkdir()
        pins, pin_report = verify.check_pins(PINS_FILE, REPO_ROOT)
        for task_id in (
            "BOARD",
            "BOOT",
            "SPEC",
            "TASK",
            "RUNE",
            "VM",
            "IPC",
            "CAPS",
            "SMP",
            "SURFACE",
            "COMP",
            "DIRECT",
            "SHELL",
            "CORPUS",
            "WASM",
            "HOST",
            "BUDGET",
            "PROOF",
            "LOCAL",
            "BLOCK",
            "SERV",
            "KEYS",
            "STORE",
            "MEM",
            "PORT",
            "NET",
            "UPDATE",
            "RECOVER",
            "EFFECT",
            "AUDIT",
            "AGENT",
            "VIEWS",
            "PLAN",
            "SHARE",
            "GPU",
            "NPROBE",
            "NPU",
            "RADIO",
            "RENDER",
            "PLACE",
            "POWER",
            "MEDIA",
            "ACCESS",
            "COMPAT",
            "REGISTRY",
            "PATCH",
            "LIFE",
            "METAL",
            "DMA",
            "IO",
            "MOVE",
            "POOL",
            "FORK",
            "MIGRATE",
            "COMPILER",
            "FLEET",
            "DESK",
            "G0",
            "G1",
            "G2",
            "G3",
            "G4",
            "G5",
        ):
            with self.assertRaises(verify.VerificationError) as ctx:
                verify.TASK_EXECUTORS[task_id](
                    pins,
                    pin_report,
                    empty_repo,
                    self.out_dir / task_id,
                    ["verify.py", f"verify-{task_id.lower()}"],
                )
            self.assertIn(f"{task_id} source path not present", str(ctx.exception))

        visual_out = self.out_dir / "VISUAL"
        with self.assertRaises(verify.VerificationError) as ctx:
            verify.execute_verify_visual(
                pins,
                pin_report,
                empty_repo,
                visual_out,
                ["verify.py", "verify-visual"],
            )
        self.assertIn("VISUAL source path not present", str(ctx.exception))
        self.assertFalse((visual_out / "report.json").exists())

        r0_out = self.out_dir / "R0-missing"
        with self.assertRaises(verify.VerificationError):
            verify.run_verify_r0(PINS_FILE, empty_repo, r0_out, ["verify.py", "verify-r0"])
        self.assertFalse((r0_out / "report.json").exists())

    def test_wave1_tasks_are_wired_for_tasks_workspace_and_subcommands(self) -> None:
        wave1_tasks = (
            "NET",
            "UPDATE",
            "RECOVER",
            "EFFECT",
            "AUDIT",
            "AGENT",
            "VIEWS",
            "PLAN",
            "SHARE",
            "GPU",
            "NPROBE",
            "NPU",
            "RENDER",
            "PLACE",
            "POWER",
            "MEDIA",
            "ACCESS",
            "COMPAT",
            "REGISTRY",
            "PATCH",
            "LIFE",
        )
        wave1_workspace_dirs = (
            "drivers/gpu",
            "drivers/npu",
            "platform/power",
            "runtime/guests",
            "sdk/registry",
            "services/agents",
            "services/collaboration",
            "services/effects",
            "services/evidence",
            "services/evolution",
            "services/intent",
            "services/media",
            "services/network",
            "services/placement",
            "services/update",
            "ui/accessibility",
            "ui/generated",
            "ui/graphics",
        )
        for task_id in wave1_tasks:
            self.assertIn(task_id, verify.TASK_INPUTS)
            self.assertIn(task_id, verify.TASK_EXECUTORS)
            self.assertIn(task_id, verify.R0_TASK_ORDER)
            subcommand = f"verify-{task_id.lower()}"
            self.assertEqual(verify.VERIFY_SUBCOMMAND_TO_TASK[subcommand], task_id)
        for rel_dir in wave1_workspace_dirs:
            self.assertIn(rel_dir, verify.BASE_BUILD_INPUTS)
            self.assertIn(rel_dir, verify.ROOT_WORKSPACE_MEMBER_DIRS)
            self.assertTrue((REPO_ROOT / rel_dir / "Cargo.toml").is_file())

        for task_id in ("GPU", "NPROBE", "NPU", "RENDER", "PLACE", "POWER", "MEDIA"):
            spec = verify.WAVE1_RUST_TASK_SPECS[task_id]
            self.assertEqual(spec["physical_status"], "blocked")
            self.assertIn("blocked", spec["marker"])

    def test_wave2_tasks_are_wired_for_subcommands_and_blocked_surface_fields(
        self,
    ) -> None:
        wave2_tasks = (
            "METAL",
            "DMA",
            "IO",
            "MOVE",
            "POOL",
            "FORK",
            "MIGRATE",
            "COMPILER",
            "FLEET",
            "DESK",
            "G0",
            "G1",
            "G2",
            "G3",
            "G4",
            "G5",
        )
        wave2_workspace_dirs = (
            "drivers/native",
            "kernel/devices",
            "ui/theme",
            "ui/desktop",
        )
        for task_id in wave2_tasks:
            self.assertIn(task_id, verify.TASK_INPUTS)
            self.assertIn(task_id, verify.TASK_EXECUTORS)
            self.assertIn(task_id, verify.R0_TASK_ORDER)
            subcommand = f"verify-{task_id.lower()}"
            self.assertEqual(verify.VERIFY_SUBCOMMAND_TO_TASK[subcommand], task_id)
        for rel_dir in wave2_workspace_dirs:
            self.assertIn(rel_dir, verify.BASE_BUILD_INPUTS)
            self.assertIn(rel_dir, verify.ROOT_WORKSPACE_MEMBER_DIRS)
            self.assertTrue((REPO_ROOT / rel_dir / "Cargo.toml").is_file())

        for task_id in ("METAL", "DMA", "IO", "MOVE", "POOL", "MIGRATE"):
            spec = verify.WAVE2_RUST_TASK_SPECS[task_id]
            self.assertEqual(spec["physical_status"], "blocked")
            self.assertNotEqual(spec["qualification"], "pass")
            self.assertTrue(spec["marker"] is None or "physical" in spec["marker"])
        for task_id in ("FORK", "COMPILER", "FLEET", "DESK", "G0", "G1", "G2", "G3", "G4", "G5"):
            spec = verify.WAVE2_PYTHON_TASK_SPECS[task_id]
            self.assertEqual(spec["physical_status"], "blocked")
            self.assertNotEqual(spec["qualification"], "pass")
            self.assertEqual(spec["expected_exit_codes"] != (), True)
        for gate_id in ("G0", "G1", "G2", "G3", "G4", "G5"):
            self.assertTrue(verify.WAVE2_PYTHON_TASK_SPECS[gate_id]["is_gate"])
        for gate_id in ("G0", "G4", "G5"):
            self.assertNotEqual(
                verify.WAVE2_PYTHON_TASK_SPECS[gate_id]["expected_exit_codes"], (0,)
            )
        self.assertEqual(
            verify.WAVE2_PYTHON_TASK_SPECS["DESK"]["expected_marker"],
            verify.DESK_DRILL_MARKER,
        )
        self.assertEqual(
            verify.WAVE2_PYTHON_TASK_SPECS["FORK"]["expected_marker"],
            verify.FORK_DRILL_MARKER,
        )

        self.assertFalse(verify.WAVE2_PYTHON_TASK_SPECS["FORK"]["is_gate"])
        self.assertNotIn("verify-visual", verify.VERIFY_SUBCOMMAND_TO_TASK)
        self.assertNotIn("VISUAL", verify.TASK_EXECUTORS)
        self.assertNotIn("VISUAL", verify.TASK_INPUTS)

    def test_visual_preview_commands_and_fixtures(self) -> None:
        commands = verify.visual_preview_commands(
            self.base_pins, REPO_ROOT, self.work / "visual-target"
        )
        self.assertEqual(commands["theme_preview"][0], sys.executable)
        self.assertIn("render_preview.py", commands["theme_preview"][-2])
        self.assertEqual(commands["theme_preview"][-1], "--check")
        desktop = commands["desktop_preview"]
        self.assertIn("auxos-desktop-showcase", desktop)
        self.assertIn("auxos-desktop-render", desktop)
        self.assertEqual(desktop[-2:], ["--", "--check"])

        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        theme_proc = subprocess.run(
            commands["theme_preview"],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(theme_proc.returncode, 0, theme_proc.stderr)
        self.assertIn("style guide OK", theme_proc.stdout)
        self.assertIn("contrast_checks=213", theme_proc.stdout)

        fixtures = verify.validate_visual_fixtures(REPO_ROOT)
        self.assertEqual(fixtures["theme_svg_root"], "{http://www.w3.org/2000/svg}svg")
        self.assertEqual(fixtures["desktop_svg_root"], "{http://www.w3.org/2000/svg}svg")
        self.assertEqual(len(str(fixtures["theme_svg_sha256"])), 64)
        self.assertEqual(len(str(fixtures["desktop_svg_sha256"])), 64)

    def test_rune_vendor_isolation_requires_config_and_isolates_cargo_home(self) -> None:
        fake_rune = self.work / "fake-rune"
        fake_rune.mkdir()
        tmp_root = self.work / "rune-tmp"
        tmp_root.mkdir()

        # Empty vendor/ without .cargo/config.toml must NOT claim "vendored".
        (fake_rune / "vendor").mkdir()
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AUXOS_VENDOR_DIR", None)
            env_no_cfg, args_no_cfg, mode_no_cfg = verify.rune_cargo_env(
                self.base_pins, fake_rune, tmp_root
            )
            self.assertEqual(mode_no_cfg, "host_cargo_home_cache_transitional")
            self.assertEqual(args_no_cfg, [])
            self.assertNotEqual(env_no_cfg.get("CARGO_HOME"), str(tmp_root / "empty-cargo-home"))

            # With both vendor/ and .cargo/config.toml, CARGO_HOME must be isolated to an empty dir.
            (fake_rune / ".cargo").mkdir()
            (fake_rune / ".cargo" / "config.toml").write_text(
                "[source.vendored-sources]\n", encoding="utf-8"
            )
            env_vendored, args_vendored, mode_vendored = verify.rune_cargo_env(
                self.base_pins, fake_rune, tmp_root
            )
            self.assertEqual(mode_vendored, "vendored")
            self.assertEqual(args_vendored, [])
            isolated_home = Path(env_vendored["CARGO_HOME"])
            self.assertEqual(isolated_home, tmp_root / "empty-cargo-home")
            self.assertTrue(isolated_home.is_dir())
            self.assertEqual(list(isolated_home.iterdir()), [])

        # Option B (AUXOS_VENDOR_DIR): fail closed on missing dir or missing config.
        missing_vendor = self.work / "no-such-vendor"
        with mock.patch.dict(os.environ, {"AUXOS_VENDOR_DIR": str(missing_vendor)}):
            with self.assertRaises(verify.VerificationError):
                verify.rune_cargo_env(self.base_pins, fake_rune, tmp_root)

        ext_vendor = self.work / "ext-vendor"
        ext_vendor.mkdir()
        with mock.patch.dict(os.environ, {"AUXOS_VENDOR_DIR": str(ext_vendor)}):
            with self.assertRaises(verify.VerificationError):
                verify.rune_cargo_env(self.base_pins, fake_rune, tmp_root)

        # Valid AUXOS_VENDOR_DIR with config.toml isolates CARGO_HOME and passes --config.
        ext_cfg = ext_vendor / "config.toml"
        ext_cfg.write_text("[source.vendored-sources]\ndirectory = \"vendor\"\n", encoding="utf-8")
        ext_tmp = self.work / "ext-rune-tmp"
        ext_tmp.mkdir()
        with mock.patch.dict(os.environ, {"AUXOS_VENDOR_DIR": str(ext_vendor)}):
            env_ext, args_ext, mode_ext = verify.rune_cargo_env(self.base_pins, fake_rune, ext_tmp)
        self.assertEqual(mode_ext, "vendored_external")
        self.assertEqual(args_ext, ["--config", str(ext_cfg.resolve())])
        ext_home = Path(env_ext["CARGO_HOME"])
        self.assertEqual(ext_home, ext_tmp / "empty-cargo-home")
        self.assertTrue(ext_home.is_dir())
        self.assertEqual(list(ext_home.iterdir()), [])

    def test_repro_build_produces_identical_unsigned_bytes_in_isolated_dir(self) -> None:
        spy_bin = self.work / "spy-cc-bin"
        spy_bin.mkdir(exist_ok=True)
        cc_marker = self.work / "cc-spy-invoked"
        write_spy_executable(spy_bin, "cc", cc_marker)

        env = dict(os.environ)
        env["PATH"] = f"{spy_bin}:{env['PATH']}"

        proc = self.run_verify(["repro-build", "--out-dir", str(self.out_dir)], env=env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(
            cc_marker.exists(),
            "PATH cc spy was invoked; repro-build must pin -C linker to pins.darwin_linker.cc_binary",
        )
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["byte_identical"])
        self.assertTrue(payload["unsigned"])
        self.assertEqual(len(payload["builds"]), 2)
        self.assertEqual(payload["builds"][0]["sha256"], payload["builds"][1]["sha256"])
        self.assertEqual(payload["builds"][0]["host_path_leaks"], [])
        self.assertEqual(payload["builds"][1]["host_path_leaks"], [])
        self.assertTrue((self.out_dir / "repro-build.json").is_file())
        self.assertFalse((REPO_ROOT / "build" / "fixture" / "target").exists())


if __name__ == "__main__":
    unittest.main()
