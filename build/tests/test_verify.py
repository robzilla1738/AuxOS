"""Positive and negative tests for AuxOS verification harness (build/verify.py)."""

from __future__ import annotations

import copy
import hashlib
import io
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

    def test_verify_r0_propagates_full_task_and_gate_blockers(self) -> None:
        reports = {
            "TASK": {"status": "passed", "clean_inputs": True, "dirty_inputs": []},
            "METAL": {
                "status": "passed",
                "full_task_passed": False,
                "physical_status": "blocked",
                "software_only": True,
                "clean_inputs": True,
                "dirty_inputs": [],
            },
            "G0": {
                "status": "passed",
                "full_task_passed": False,
                "full_gate_passed": False,
                "physical_status": "blocked",
                "clean_inputs": True,
                "dirty_inputs": [],
            },
        }

        def make_executor(task_id: str):
            def executor(pins, pin_report, repo_root, out_dir, invoked_command):
                out_dir.mkdir(parents=True, exist_ok=True)
                payload = {"task": task_id, **reports[task_id]}
                (out_dir / "report.json").write_text(
                    json.dumps(payload), encoding="utf-8"
                )
                return payload

            return executor

        executors = {task_id: make_executor(task_id) for task_id in reports}
        with (
            mock.patch.object(verify, "check_pins", return_value=({}, {})),
            mock.patch.object(
                verify,
                "git_source_state",
                return_value={
                    "revision": "a" * 40,
                    "clean_inputs": True,
                    "dirty_inputs": [],
                },
            ),
            mock.patch.object(
                verify, "R0_TASK_ORDER", ("TASK", "METAL", "G0")
            ),
            mock.patch.dict(verify.TASK_EXECUTORS, executors, clear=False),
        ):
            report = verify.run_verify_r0(
                PINS_FILE, self.work, self.out_dir / "R0", ["verify.py", "verify-r0"]
            )
        self.assertEqual(report["tasks"]["TASK"]["status"], "passed")
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["tasks"]["METAL"]["status"], "incomplete")
        self.assertEqual(report["tasks"]["METAL"]["software_status"], "passed")
        self.assertFalse(report["tasks"]["METAL"]["full_task_passed"])
        self.assertEqual(report["tasks"]["G0"]["status"], "incomplete")
        self.assertFalse(report["tasks"]["G0"]["full_gate_passed"])
        self.assertEqual(report["tasks"]["G0"]["software_status"], "passed")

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

    def _fake_logged_result(self, log_path: Path, stdout: str = "") -> dict:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text(f"mock log {log_path.name}\n", encoding="utf-8")
        return {
            "command": ["mock"],
            "exit_code": 0,
            "log_file": log_path.name,
            "log_sha256": verify.sha256_file(log_path),
            "stdout": stdout,
            "stderr": "",
        }

    def _write_fake_vm_preview_build(
        self, build_dir: Path, variant: str = "base"
    ) -> None:
        build_dir.mkdir(parents=True, exist_ok=True)
        payloads = {
            "auxos-vm-desktop.elf": f"elf-{variant}".encode(),
            "target/x86_64-unknown-uefi/release/auxos-uefi-loader.efi": f"loader-{variant}".encode(),
            "target/x86_64-unknown-none/release/auxos-boot-kernel": f"kernel-{variant}".encode(),
            "auxos-vm-preview.img": f"raw-{variant}".encode(),
            "auxos-vm-preview.iso": f"iso-{variant}".encode(),
        }
        workspace = {}
        for rel, data in payloads.items():
            path = build_dir / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            workspace[rel] = (verify.sha256_bytes(data), len(data))
        loader_rel = "target/x86_64-unknown-uefi/release/auxos-uefi-loader.efi"
        kernel_rel = "target/x86_64-unknown-none/release/auxos-boot-kernel"
        report = {
            "schema": "auxos.vm_image.report.v1",
            "loader": {"sha256": workspace[loader_rel][0], "size": workspace[loader_rel][1]},
            "kernel": {"sha256": workspace[kernel_rel][0], "size": workspace[kernel_rel][1]},
            "raw": {
                "sha256": workspace["auxos-vm-preview.img"][0],
                "size": workspace["auxos-vm-preview.img"][1],
            },
            "iso": {
                "sha256": workspace["auxos-vm-preview.iso"][0],
                "size": workspace["auxos-vm-preview.iso"][1],
            },
        }
        (build_dir / "report.json").write_text(
            json.dumps(report, sort_keys=True) + "\n", encoding="utf-8"
        )

    def _mock_vm_preview_run_checked(self, config: dict | None = None):
        cfg = {
            "marker": "normal",
            "persistence_override": None,
            "module_fail": False,
            "vm_image_fail": False,
            "entropy_fail": False,
            "net_fail": False,
            "ab_fail": False,
        }
        if config:
            cfg.update(config)
        calls = []

        def side_effect(cmd, cwd, env, log_path, label):
            calls.append({"cmd": list(cmd), "label": label, "log_path": str(log_path)})
            cmd_text = " ".join(str(part) for part in cmd)
            if "verify/vm_preview/tests" in cmd_text and "unittest" in cmd_text:
                return self._fake_logged_result(Path(log_path))
            if "build/tests/test_vm_image.py" in cmd_text:
                if cfg.get("vm_image_fail"):
                    raise verify.VerificationError("VM_PREVIEW image tests failed")
                return self._fake_logged_result(
                    Path(log_path), stdout="Ran 15 tests in 0.010s\n\nOK\n"
                )
            if "run_module_tests.py" in cmd_text:
                report_path = Path(cmd[cmd.index("--report") + 1])
                report_path.parent.mkdir(parents=True, exist_ok=True)
                status = "failed" if cfg.get("module_fail") else "passed"
                report_path.write_text(
                    json.dumps(
                        {
                            "schema": 1,
                            "aggregate": {
                                "status": status,
                                "modules_failed": 1 if cfg.get("module_fail") else 0,
                            },
                        },
                        sort_keys=True,
                    )
                    + "\n",
                    encoding="utf-8",
                )
                return self._fake_logged_result(Path(log_path))
            if "build_vm_preview.py" in cmd_text:
                build_dir = Path(cmd[cmd.index("--out-dir") + 1])
                self._write_fake_vm_preview_build(
                    build_dir, variant=cfg.get("build_variant", "base")
                )
                return self._fake_logged_result(Path(log_path))
            if any(
                script in cmd_text
                for script in (
                    "entropy_drill.py",
                    "net_drill.py",
                    "ab_drill.py",
                )
            ):
                report_path = Path(cmd[cmd.index("--report") + 1])
                report_path.parent.mkdir(parents=True, exist_ok=True)
                if "ab_drill.py" in cmd_text:
                    if cfg.get("ab_fail"):
                        raise verify.VerificationError(
                            "VM_PREVIEW extended ab drill failed"
                        )
                    payload = {
                        "schema": verify.VM_PREVIEW_EXTENDED_SCHEMAS["ab"],
                        "status": "pass",
                        "summary": {"total": 1, "passed": 1, "failed": 0},
                        "cases": [{"name": "case", "status": "pass"}],
                    }
                    report_text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
                    report_path.write_text(report_text, encoding="utf-8")
                    digest = hashlib.sha256(report_text.encode()).hexdigest()
                    stdout = (
                        "VM_AB_DRILL status=pass mode=fat32 cases=1 "
                        f"passed=1 failed=0 report_sha256={digest}\n"
                    )
                    return self._fake_logged_result(Path(log_path), stdout=stdout)
                kind = "entropy" if "entropy_drill.py" in cmd_text else "net"
                if cfg.get(f"{kind}_fail"):
                    raise verify.VerificationError(
                        f"VM_PREVIEW extended {kind} drill failed"
                    )
                payload = {
                    "schema": verify.VM_PREVIEW_EXTENDED_SCHEMAS[kind],
                    "result": "pass",
                    "errors": [],
                    "cases": {},
                }
                report_path.write_text(
                    json.dumps(payload, sort_keys=True) + "\n", encoding="utf-8"
                )
                stdout = json.dumps({"result": "pass", "errors": []}) + "\n"
                return self._fake_logged_result(Path(log_path), stdout=stdout)
            if "verify/vm_preview/drill.py" in cmd_text:
                mode = cmd[cmd.index("--mode") + 1]
                mode_out = Path(cmd[cmd.index("--out-dir") + 1])
                report_path = Path(cmd[cmd.index("--report") + 1])
                mode_out.mkdir(parents=True, exist_ok=True)
                shots = []
                png = "screen-0-home.png"
                (mode_out / png).write_bytes(b"png-home")
                shots.append({"stage": "home", "png": png, "sha256": "c" * 64})
                checked = cfg.get("persistence_override")
                if checked is None:
                    checked = mode == "raw"
                persistence = (
                    {"checked": bool(checked)}
                    if mode == "raw"
                    else {"checked": False, "reason": "iso is read-only"}
                )
                key_sequence = ["tab", "ret", "r", "tab", "ret"]
                payload = {
                    "status": "pass",
                    "mode": mode,
                    "image": cmd[cmd.index("--image") + 1],
                    "screenshots": shots,
                    "key_sequence": key_sequence,
                    "persistence": persistence,
                    "frame_hashes": ["d" * 64],
                    "serial": [f"serial-{mode}.log"],
                }
                report_path.write_text(
                    json.dumps(payload, sort_keys=True) + "\n", encoding="utf-8"
                )
                digest = hashlib.sha256(
                    json.dumps(payload, sort_keys=True).encode()
                ).hexdigest()
                marker_line = (
                    f"VM_PREVIEW_DRILL status=pass mode={mode} "
                    f"screenshots={len(shots)} keys={len(key_sequence)} "
                    f"persistence={1 if persistence.get('checked') else 0} "
                    f"report_sha256={digest}"
                )
                stdout = marker_line + "\n"
                if cfg.get("marker") == "missing":
                    stdout = "no drill marker here\n"
                elif cfg.get("marker") == "status_fail":
                    stdout = marker_line.replace("status=pass", "status=fail") + "\n"
                return self._fake_logged_result(Path(log_path), stdout=stdout)
            raise AssertionError(f"unexpected command: {cmd}")

        return side_effect, calls

    def test_vm_preview_subcommands_parse_and_dispatch(self) -> None:
        self.assertIn("build/auxfs.py", verify.VM_PREVIEW_INPUTS)
        parser = verify.build_parser()
        args = parser.parse_args(
            [
                "vm-preview",
                "--modes",
                "both",
                "--skip-build",
                "--skip-drill",
                "--extended",
                "--qemu",
                "/bin/qemu",
                "--code-firmware",
                "/fw/code.fd",
                "--vars-template",
                "/fw/vars.fd",
                "--rune-source",
                "/src/rune",
                "--bytemuck-source",
                "/src/bytemuck",
                "--rune-vendor-dir",
                "/src/vendor",
                "--task-id",
                "VM_PREVIEW_X",
            ]
        )
        self.assertEqual(args.subcommand, "vm-preview")
        self.assertEqual(args.modes, "both")
        self.assertTrue(args.skip_build)
        self.assertTrue(args.skip_drill)
        self.assertTrue(args.extended)
        self.assertEqual(args.qemu, "/bin/qemu")
        self.assertEqual(args.code_firmware, Path("/fw/code.fd"))
        self.assertEqual(args.vars_template, Path("/fw/vars.fd"))
        self.assertEqual(args.rune_source, Path("/src/rune"))
        self.assertEqual(args.bytemuck_source, Path("/src/bytemuck"))
        self.assertEqual(args.rune_vendor_dir, Path("/src/vendor"))
        self.assertEqual(args.task_id, "VM_PREVIEW_X")

        repro_args = parser.parse_args(["repro-vm-preview", "--out-dir", str(self.out_dir)])
        self.assertEqual(repro_args.subcommand, "repro-vm-preview")
        self.assertEqual(repro_args.out_dir, self.out_dir)

        with (
            mock.patch.object(
                verify, "run_verify_vm_preview", return_value={"task": "VM_PREVIEW"}
            ) as mock_vm,
            mock.patch.object(sys, "stdout", new=io.StringIO()),
        ):
            rc = verify.main(
                [
                    "vm-preview",
                    "--out-dir",
                    str(self.out_dir),
                    "--modes",
                    "both",
                    "--skip-build",
                    "--extended",
                ]
            )
        self.assertEqual(rc, 0)
        mock_vm.assert_called_once()
        call_kwargs = mock_vm.call_args.kwargs
        self.assertEqual(call_kwargs["modes"], "both")
        self.assertTrue(call_kwargs["skip_build"])
        self.assertTrue(call_kwargs["extended"])
        self.assertEqual(call_kwargs["task_id"], "VM_PREVIEW")

        with (
            mock.patch.object(
                verify,
                "run_repro_vm_preview",
                return_value={"task": "VM_PREVIEW_REPRO"},
            ) as mock_repro,
            mock.patch.object(sys, "stdout", new=io.StringIO()),
        ):
            rc = verify.main(
                ["repro-vm-preview", "--out-dir", str(self.out_dir), "--rune-source", "/src/rune"]
            )
        self.assertEqual(rc, 0)
        mock_repro.assert_called_once()
        self.assertEqual(
            mock_repro.call_args.kwargs["rune_source"], Path("/src/rune")
        )

    def test_vm_preview_and_repro_pin_failure_short_circuits(self) -> None:
        for runner, subcommand in (
            (verify.run_verify_vm_preview, "vm-preview"),
            (verify.run_repro_vm_preview, "repro-vm-preview"),
        ):
            with self.subTest(subcommand=subcommand):
                out_dir = self.out_dir / subcommand
                with (
                    mock.patch.object(
                        verify,
                        "check_pins",
                        side_effect=verify.VerificationError("pin gate boom"),
                    ),
                    mock.patch.object(verify, "run_checked") as run_checked,
                ):
                    with self.assertRaises(verify.VerificationError) as ctx:
                        runner(PINS_FILE, REPO_ROOT, out_dir, ["verify.py", subcommand])
                self.assertIn("pin gate boom", str(ctx.exception))
                run_checked.assert_not_called()
                self.assertFalse((out_dir / "report.json").exists())

    def test_vm_preview_mocked_build_and_drill_success_report(self) -> None:
        side_effect, calls = self._mock_vm_preview_run_checked()
        with (
            mock.patch.object(
                verify,
                "check_pins",
                return_value=(self.base_pins, {"pins_manifest_sha256": "0" * 64}),
            ),
            mock.patch.object(
                verify,
                "git_source_state",
                return_value={
                    "revision": "a" * 40,
                    "clean_inputs": True,
                    "dirty_inputs": [],
                },
            ),
            mock.patch.object(verify, "run_checked", side_effect=side_effect),
        ):
            report = verify.run_verify_vm_preview(
                PINS_FILE,
                REPO_ROOT,
                self.out_dir,
                ["verify.py", "vm-preview", "--modes", "both"],
                modes="both",
                qemu="/mock/qemu",
                code_firmware=Path("/mock/code.fd"),
                vars_template=Path("/mock/vars.fd"),
            )
        self.assertEqual(report["task"], "VM_PREVIEW")
        self.assertEqual(report["status"], "passed")
        self.assertTrue(report["software_only"])
        self.assertEqual(report["physical_status"], "blocked")
        self.assertEqual(report["qualification"], "vm_preview_only")
        self.assertFalse(report["full_task_passed"])
        self.assertEqual(report["blockers"][0]["id"], "physical_hardware")
        self.assertEqual(set(report["drills"]), {"raw", "iso"})
        self.assertTrue(report["drills"]["raw"]["persistence_checked"])
        self.assertFalse(report["drills"]["iso"]["persistence_checked"])
        self.assertIn("VM_PREVIEW_DRILL status=pass mode=raw", report["markers"]["raw"])
        self.assertIn("mode=iso", report["markers"]["iso"])
        self.assertEqual(
            len(report["build"]["artifacts"]["auxos_vm_desktop_elf"]["sha256"]), 64
        )
        self.assertEqual(
            report["build"]["image_report_hashes"]["raw"],
            report["build"]["artifacts"]["auxos_vm_preview_img"]["sha256"],
        )
        self.assertEqual(report["tests"]["module_tests"]["status"], "passed")
        self.assertEqual(report["tests"]["vm_image_tests"]["status"], "passed")
        self.assertEqual(report["tests"]["vm_image_tests"]["tests_run"], 15)
        self.assertNotIn("extended", report)
        self.assertTrue((self.out_dir / "report.json").is_file())
        self.assertTrue((self.out_dir / "logs" / "vm-preview-unit-tests.log").is_file())
        self.assertTrue(
            (self.out_dir / "logs" / "vm-preview-vm-image-tests.log").is_file()
        )
        self.assertTrue((self.out_dir / "logs" / "vm-preview-module-tests.log").is_file())
        self.assertTrue((self.out_dir / "logs" / "vm-preview-build.log").is_file())
        self.assertTrue((self.out_dir / "logs" / "vm-preview-drill-raw.log").is_file())
        self.assertTrue((self.out_dir / "raw" / "drill-report.json").is_file())
        self.assertTrue((self.out_dir / "iso" / "drill-report.json").is_file())
        vm_image_cmds = [
            c for c in calls if "build/tests/test_vm_image.py" in " ".join(c["cmd"])
        ]
        self.assertEqual(len(vm_image_cmds), 1)
        self.assertFalse(
            any(
                any(
                    script in " ".join(c["cmd"])
                    for script in ("entropy_drill.py", "net_drill.py", "ab_drill.py")
                )
                for c in calls
            )
        )
        drill_cmds = [c for c in calls if "drill.py" in " ".join(c["cmd"])]
        self.assertEqual(len(drill_cmds), 2)
        self.assertIn("/mock/qemu", drill_cmds[0]["cmd"])
        self.assertIn("/mock/code.fd", drill_cmds[0]["cmd"])
        self.assertIn("/mock/vars.fd", drill_cmds[0]["cmd"])
        build_cmds = [c for c in calls if "build_vm_preview.py" in " ".join(c["cmd"])]
        self.assertEqual(len(build_cmds), 1)
        self.assertIn(str(self.out_dir / "build"), build_cmds[0]["cmd"])

    def test_vm_preview_skip_build_and_skip_drill(self) -> None:
        self._write_fake_vm_preview_build(self.out_dir / "build")
        side_effect, calls = self._mock_vm_preview_run_checked()
        with (
            mock.patch.object(
                verify,
                "git_source_state",
                return_value={
                    "revision": "a" * 40,
                    "clean_inputs": True,
                    "dirty_inputs": [],
                },
            ),
            mock.patch.object(verify, "run_checked", side_effect=side_effect),
        ):
            report = verify.execute_verify_vm_preview(
                self.base_pins,
                {"pins": True},
                REPO_ROOT,
                self.out_dir,
                ["verify.py", "vm-preview", "--skip-build", "--skip-drill", "--extended"],
                skip_build=True,
                skip_drill=True,
                extended=True,
            )
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["build"]["status"], "skipped")
        self.assertTrue(report["drill_skipped"])
        self.assertEqual(report["drills"], {})
        self.assertEqual(report["markers"], {})
        self.assertEqual(report["extended"]["status"], "skipped")
        self.assertEqual(report["extended"]["drills"], {})
        self.assertFalse(
            any("build_vm_preview.py" in " ".join(c["cmd"]) for c in calls)
        )
        self.assertFalse(any("drill.py" in " ".join(c["cmd"]) for c in calls))

    def test_vm_preview_drill_failures_fail_closed(self) -> None:
        cases = (
            ({"marker": "missing"}, "marker missing"),
            ({"marker": "status_fail"}, "did not pass"),
            (
                {"persistence_override": False},
                "raw VM_PREVIEW drill did not verify AuxFS persistence",
            ),
        )
        for index, (cfg, expected) in enumerate(cases):
            with self.subTest(cfg=cfg):
                out_dir = self.work / f"vm-preview-fail-{index}"
                side_effect, _ = self._mock_vm_preview_run_checked(cfg)
                with (
                    mock.patch.object(
                        verify,
                        "git_source_state",
                        return_value={
                            "revision": "a" * 40,
                            "clean_inputs": True,
                            "dirty_inputs": [],
                        },
                    ),
                    mock.patch.object(verify, "run_checked", side_effect=side_effect),
                ):
                    with self.assertRaises(verify.VerificationError) as ctx:
                        verify.execute_verify_vm_preview(
                            self.base_pins,
                            {"pins": True},
                            REPO_ROOT,
                            out_dir,
                            ["verify.py", "vm-preview"],
                            modes="raw",
                        )
                self.assertIn(expected, str(ctx.exception))
                payload = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
                self.assertEqual(payload["status"], "failed")
                self.assertFalse(payload["full_task_passed"])
                self.assertTrue(payload["software_only"])

    def test_vm_preview_extended_drills_mocked(self) -> None:
        side_effect, calls = self._mock_vm_preview_run_checked()
        with (
            mock.patch.object(
                verify,
                "git_source_state",
                return_value={
                    "revision": "a" * 40,
                    "clean_inputs": True,
                    "dirty_inputs": [],
                },
            ),
            mock.patch.object(verify, "run_checked", side_effect=side_effect),
        ):
            report = verify.execute_verify_vm_preview(
                self.base_pins,
                {"pins": True},
                REPO_ROOT,
                self.out_dir,
                ["verify.py", "vm-preview", "--modes", "both", "--extended"],
                modes="both",
                extended=True,
            )
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["extended"]["status"], "passed")
        self.assertEqual(
            set(report["extended"]["drills"]),
            {"entropy", "net", "ab_raw", "ab_iso"},
        )
        for name, entry in report["extended"]["drills"].items():
            self.assertEqual(entry["status"], "passed")
            self.assertEqual(entry["result"], "pass")
            self.assertTrue(entry["marker"])
            self.assertEqual(len(entry["report_sha256"]), 64)
            report_file = self.out_dir / entry["report"]
            self.assertTrue(report_file.is_file())
            self.assertEqual(entry["report_sha256"], verify.sha256_file(report_file))
            self.assertTrue((self.out_dir / entry["log"]).is_file())
        self.assertIn(
            "VM_AB_DRILL status=pass", report["extended"]["markers"]["ab_raw"]
        )
        self.assertIn(
            "VM_AB_DRILL status=pass", report["extended"]["markers"]["ab_iso"]
        )
        step_names = [step["name"] for step in report["steps"]]
        for name in ("entropy", "net", "ab_raw", "ab_iso"):
            self.assertIn(f"vm_preview_extended_{name}", step_names)

        extended_cmds = [
            call
            for call in calls
            if any(
                script in " ".join(call["cmd"])
                for script in ("entropy_drill.py", "net_drill.py", "ab_drill.py")
            )
        ]
        self.assertEqual(len(extended_cmds), 4)
        entropy_cmds = [
            call for call in extended_cmds if "entropy_drill.py" in " ".join(call["cmd"])
        ]
        net_cmds = [
            call for call in extended_cmds if "net_drill.py" in " ".join(call["cmd"])
        ]
        ab_cmds = [
            call for call in extended_cmds if "ab_drill.py" in " ".join(call["cmd"])
        ]
        self.assertEqual(len(entropy_cmds), 1)
        self.assertEqual(len(net_cmds), 1)
        self.assertEqual(len(ab_cmds), 2)
        self.assertIn("auxos-vm-preview.img", " ".join(entropy_cmds[0]["cmd"]))
        self.assertIn("auxos-vm-preview.img", " ".join(net_cmds[0]["cmd"]))
        ab_images = sorted(
            call["cmd"][call["cmd"].index("--image") + 1] for call in ab_cmds
        )
        self.assertTrue(any(path.endswith("auxos-vm-preview.img") for path in ab_images))
        self.assertTrue(any(path.endswith("auxos-vm-preview.iso") for path in ab_images))

    def test_vm_preview_vm_image_test_failure_fails_run(self) -> None:
        side_effect, calls = self._mock_vm_preview_run_checked({"vm_image_fail": True})
        with (
            mock.patch.object(
                verify,
                "git_source_state",
                return_value={
                    "revision": "a" * 40,
                    "clean_inputs": True,
                    "dirty_inputs": [],
                },
            ),
            mock.patch.object(verify, "run_checked", side_effect=side_effect),
        ):
            with self.assertRaises(verify.VerificationError) as ctx:
                verify.execute_verify_vm_preview(
                    self.base_pins,
                    {"pins": True},
                    REPO_ROOT,
                    self.out_dir,
                    ["verify.py", "vm-preview"],
                )
        self.assertIn("VM_PREVIEW image tests failed", str(ctx.exception))
        payload = json.loads(
            (self.out_dir / "report.json").read_text(encoding="utf-8")
        )
        self.assertEqual(payload["status"], "failed")
        self.assertTrue(payload["software_only"])
        self.assertFalse(payload["full_task_passed"])
        self.assertFalse(
            any("build_vm_preview.py" in " ".join(call["cmd"]) for call in calls)
        )

    def test_repro_vm_preview_identical_and_mismatch(self) -> None:
        def side_effect_ok(cmd, cwd, env, log_path, label):
            build_dir = Path(cmd[cmd.index("--out-dir") + 1])
            self._write_fake_vm_preview_build(build_dir, variant="same")
            return self._fake_logged_result(Path(log_path))

        ok_out = self.out_dir / "repro-ok"
        with (
            mock.patch.object(
                verify,
                "check_pins",
                return_value=(self.base_pins, {"pins": True}),
            ),
            mock.patch.object(
                verify,
                "git_source_state",
                return_value={
                    "revision": "a" * 40,
                    "clean_inputs": True,
                    "dirty_inputs": [],
                },
            ),
            mock.patch.object(verify, "run_checked", side_effect=side_effect_ok),
        ):
            report = verify.run_repro_vm_preview(
                PINS_FILE,
                REPO_ROOT,
                ok_out,
                ["verify.py", "repro-vm-preview"],
            )
        self.assertEqual(report["task"], "VM_PREVIEW_REPRO")
        self.assertEqual(report["status"], "passed")
        self.assertTrue(report["byte_identical"])
        self.assertEqual(report["mismatches"], [])
        self.assertEqual(set(report["artifacts"]), {"a", "b"})
        artifacts_a = report["artifacts"]["a"]
        artifacts_b = report["artifacts"]["b"]
        for key in verify.VM_PREVIEW_REPRO_ARTIFACTS:
            self.assertEqual(artifacts_a[key]["sha256"], artifacts_b[key]["sha256"])
            self.assertEqual(artifacts_a[key]["size"], artifacts_b[key]["size"])
        self.assertEqual(
            artifacts_a["image_report"]["image_report_hashes"],
            artifacts_b["image_report"]["image_report_hashes"],
        )
        self.assertTrue((ok_out / "report.json").is_file())
        self.assertTrue((ok_out / "logs" / "repro-vm-preview-a.log").is_file())
        self.assertEqual(report["blockers"][0]["id"], "physical_hardware")
        self.assertTrue(report["software_only"])
        self.assertEqual(report["physical_status"], "blocked")

        build_count = {"n": 0}

        def side_effect_mismatch(cmd, cwd, env, log_path, label):
            build_dir = Path(cmd[cmd.index("--out-dir") + 1])
            build_count["n"] += 1
            self._write_fake_vm_preview_build(
                build_dir, variant="same" if build_count["n"] == 1 else "different"
            )
            return self._fake_logged_result(Path(log_path))

        bad_out = self.out_dir / "repro-bad"
        with (
            mock.patch.object(
                verify,
                "check_pins",
                return_value=(self.base_pins, {"pins": True}),
            ),
            mock.patch.object(
                verify,
                "git_source_state",
                return_value={
                    "revision": "a" * 40,
                    "clean_inputs": True,
                    "dirty_inputs": [],
                },
            ),
            mock.patch.object(verify, "run_checked", side_effect=side_effect_mismatch),
        ):
            with self.assertRaises(verify.VerificationError) as ctx:
                verify.run_repro_vm_preview(
                    PINS_FILE,
                    REPO_ROOT,
                    bad_out,
                    ["verify.py", "repro-vm-preview"],
                )
        self.assertIn("mismatch", str(ctx.exception))
        payload = json.loads((bad_out / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(payload["status"], "failed")
        self.assertFalse(payload["byte_identical"])
        self.assertIn("auxos_vm_preview_img", payload["mismatches"])
        self.assertNotEqual(
            payload["artifacts"]["a"]["auxos_vm_preview_img"]["sha256"],
            payload["artifacts"]["b"]["auxos_vm_preview_img"]["sha256"],
        )


if __name__ == "__main__":
    unittest.main()
