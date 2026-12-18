"""Deterministic unit tests for the host bootstrap trust-chain recorder/validator."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

TESTS_DIR = Path(__file__).resolve().parent
BOOTSTRAP_DIR = TESTS_DIR.parent
sys.path.insert(0, str(BOOTSTRAP_DIR))

import trust_chain  # noqa: E402


COMMIT_STABLE = "a" * 40
COMMIT_NIGHTLY = "b" * 40


class FakeHost:
    """Deterministic synthetic repository and probe responses for trust-chain tests."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.home = root / "home"
        self.cargo_home = root / "cargo-home"
        self.rustup_home = root / "rustup-home"
        self.bin_dir = root / "fake-bin"
        self.toolchains = root / "fake-toolchains"
        for directory in (
            self.home,
            self.cargo_home / "registry",
            self.cargo_home / "git",
            self.rustup_home / "toolchains",
            self.bin_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True)

        self.rustc_shim = self.bin_dir / "rustc"
        self.cargo_shim = self.bin_dir / "cargo"
        self.cc = self.bin_dir / "cc"
        self.ld = self.bin_dir / "ld"
        self.lldb = self.bin_dir / "lldb"
        self.git = self.bin_dir / "git"
        self.python = self.bin_dir / "python3"
        self.rustc_shim.write_bytes(b"fake-rustc-shim")
        self.cargo_shim.write_bytes(b"fake-cargo-shim")
        self.cc.write_bytes(b"fake-cc-driver")
        self.ld.write_bytes(b"fake-ld-driver")
        self.lldb.write_bytes(b"fake-lldb")
        self.git.write_bytes(b"fake-git")
        self.python.write_bytes(b"fake-python")

        self.sysroots = {
            "stable": self.toolchains / "stable",
            "nightly": self.toolchains / "nightly",
        }
        for channel, sysroot in self.sysroots.items():
            (sysroot / "bin").mkdir(parents=True, exist_ok=True)
            (sysroot / "bin" / "rustc").write_bytes(f"real-rustc-{channel}".encode())
            (sysroot / "bin" / "cargo").write_bytes(f"real-cargo-{channel}".encode())

        self.rust_host = {
            "toolchain": "stable",
            "release": "1.99.1",
            "commit_hash": COMMIT_STABLE,
            "commit_date": "2026-10-13",
            "host": "aarch64-apple-darwin",
            "llvm_version": "23.1.1",
            "required_targets": ["aarch64-apple-darwin"],
            "required_components": ["cargo", "rust-src"],
        }
        self.rust_kernel = {
            "toolchain": "nightly",
            "release": "1.102.0-nightly",
            "commit_hash": COMMIT_NIGHTLY,
            "commit_date": "2026-12-09",
            "host": "aarch64-apple-darwin",
            "llvm_version": "23.1.7",
            "required_targets": ["aarch64-apple-darwin"],
            "required_components": ["cargo", "rust-src"],
        }
        self.darwin_linker = {
            "cc_binary": str(self.cc),
            "cc_version": "Fake clang version 9.9.9",
            "ld_binary": str(self.ld),
            "ld_project": "ld-27106.1",
            "sdk_version": "27.2",
            "sdk_build_version": "26B118",
        }
        self.lock_text = (
            "version = 4\n\n"
            "[[package]]\n"
            'name = "auxos-base-fixture"\n'
            'version = "0.1.0"\n'
        )
        self.policy = {
            "schema_version": 1,
            "task": "COMPILER",
            "pins_file": "build/pins.lock.json",
            "trusted_host_file": "toolchain/bootstrap/trusted_host.json",
            "required_roles": list(trust_chain.REQUIRED_TOOL_ROLES),
            "repo_inputs": [
                "Cargo.lock",
                "build/pins.lock.json",
                "rust-toolchain.toml",
                ".cargo/config.toml",
            ],
            "environment": {
                "ZERO_AR_DATE": "1",
                "CARGO_INCREMENTAL": "0",
                "CARGO_TERM_COLOR": "never",
                "CARGO_NET_OFFLINE": "true",
                "LANG": "C",
                "LC_ALL": "C",
                "TZ": "UTC",
            },
            "rustflags_template": [
                "--remap-path-prefix={src}=/auxos-src",
                "--remap-path-prefix={target}=/auxos-target",
                "-C",
                "linker={cc_binary}",
                "-C",
                "link-arg=-Wl,-no_uuid",
            ],
        }
        self.pins = {
            "rust_host": self.rust_host,
            "rust_kernel_nightly": self.rust_kernel,
            "darwin_linker": self.darwin_linker,
            "python": {"min_version": "3.10", "pinned_major_minor": "3.14"},
            "cargo_dependencies": {
                "lockfile": "Cargo.lock",
                "lockfile_sha256": trust_chain.sha256_bytes(self.lock_text.encode()),
                "offline": True,
                "external_crates_allowed": 0,
            },
            "reproducibility": {
                "source_date_epoch": 1760313600,
                "fixture_package": "auxos-base-fixture",
                "fixture_binary": "auxos-base-fixture",
            },
        }

        (root / "build").mkdir(parents=True, exist_ok=True)
        (root / ".cargo").mkdir(parents=True, exist_ok=True)
        (root / "toolchain" / "bootstrap").mkdir(parents=True, exist_ok=True)
        (root / "Cargo.lock").write_text(self.lock_text, encoding="utf-8")
        (root / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "stable"\n', encoding="utf-8")
        (root / ".cargo" / "config.toml").write_text(
            "[net]\noffline = true\n\n[build]\nincremental = false\n", encoding="utf-8"
        )
        self.policy_path = root / "toolchain" / "bootstrap" / "bootstrap_policy.json"
        self.policy_path.write_text(
            json.dumps(self.policy, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        self.pins_path = root / "build" / "pins.lock.json"
        self.pins_path.write_text(
            json.dumps(self.pins, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        self.trusted_host_path = root / "toolchain" / "bootstrap" / "trusted_host.json"
        self.env = {
            "PATH": str(self.bin_dir),
            "HOME": str(self.home),
            "CARGO_HOME": str(self.cargo_home),
            "RUSTUP_HOME": str(self.rustup_home),
        }

    def which(self, name: str) -> str | None:
        mapping = {
            "rustc": str(self.rustc_shim),
            "cargo": str(self.cargo_shim),
            "lldb": str(self.lldb),
            "git": str(self.git),
        }
        return mapping.get(name)

    def probe(self, cmd: list[str] | tuple[str, ...]) -> str:
        args = [str(part) for part in cmd]
        if args[0] == str(self.rustc_shim):
            channel = args[1].lstrip("+")
            pin = self.rust_host if channel == "stable" else self.rust_kernel
            if args[2] == "-Vv":
                return (
                    f"rustc {pin['release']} ({pin['commit_hash'][:9]} {pin['commit_date']})\n"
                    "binary: rustc\n"
                    f"commit-hash: {pin['commit_hash']}\n"
                    f"commit-date: {pin['commit_date']}\n"
                    f"host: {pin['host']}\n"
                    f"release: {pin['release']}\n"
                    f"LLVM version: {pin['llvm_version']}\n"
                )
            if args[2:] == ["--print", "sysroot"]:
                return str(self.sysroots[channel]) + "\n"
        if args[0] == str(self.cargo_shim):
            channel = args[1].lstrip("+")
            pin = self.rust_host if channel == "stable" else self.rust_kernel
            if args[2:] == ["--version"]:
                return f"cargo {pin['release']} (fake 2026-01-01)\n"
        if args == [str(self.cc), "--version"]:
            return self.darwin_linker["cc_version"] + "\n"
        if args == [str(self.ld), "-v"]:
            return f"@(#)PROGRAM:ld  PROJECT:{self.darwin_linker['ld_project']}\n"
        if args == ["xcrun", "--show-sdk-version"]:
            return self.darwin_linker["sdk_version"] + "\n"
        if args == ["xcrun", "--show-sdk-build-version"]:
            return self.darwin_linker["sdk_build_version"] + "\n"
        if args == [str(self.lldb), "--version"]:
            return "lldb-2103.0.34.407\n"
        if args == [str(self.git), "--version"]:
            return "git version 2.53.0\n"
        if args == [str(self.python), "--version"]:
            return "Python 3.14.2\n"
        raise AssertionError(f"unexpected probe command: {args!r}")

    def capture(self) -> dict:
        return trust_chain.capture_manifest(
            self.root,
            self.policy_path,
            self.pins_path,
            env=self.env,
            which=self.which,
            probe=self.probe,
            python_executable=str(self.python),
        )

    def write_trusted_host(self, manifest: dict) -> Path:
        trusted = trust_chain.build_trusted_host(manifest)
        self.trusted_host_path.write_text(
            json.dumps(trusted, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        return self.trusted_host_path

    def validate(self, manifest: dict) -> dict:
        return trust_chain.validate_manifest(
            manifest,
            self.root,
            self.policy_path,
            self.pins_path,
            self.trusted_host_path,
        )


class TrustChainTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="auxos-trust-chain-test-")
        self.addCleanup(self.temp.cleanup)
        self.host = FakeHost(Path(self.temp.name))
        self.manifest = self.host.capture()
        self.host.write_trusted_host(self.manifest)

    def test_manifest_is_deterministic_and_valid(self) -> None:
        second = self.host.capture()
        self.assertEqual(self.manifest, second)
        self.assertEqual(
            trust_chain.canonical_json(self.manifest), trust_chain.canonical_json(second)
        )
        self.assertEqual(self.manifest["chain_digest"], second["chain_digest"])
        self.assertEqual(self.manifest["schema_version"], trust_chain.SCHEMA_VERSION)
        self.assertEqual(self.manifest["task"], "COMPILER")
        self.assertEqual(set(self.manifest["tools"]), set(trust_chain.REQUIRED_TOOL_ROLES))
        self.assertEqual(len(self.manifest["tools"]), 9)
        self.assertEqual(
            self.manifest["tools"]["rustc"]["identity"]["commit_hash"], COMMIT_STABLE
        )
        self.assertEqual(
            self.manifest["tools"]["rustc.kernel"]["identity"]["commit_hash"], COMMIT_NIGHTLY
        )
        self.assertEqual(
            self.manifest["tools"]["rustc"]["sha256"],
            trust_chain.sha256_file(self.host.sysroots["stable"] / "bin" / "rustc"),
        )
        self.assertTrue(self.manifest["dependency_cache"]["offline"])
        self.assertEqual(self.manifest["dependency_cache"]["external_package_count"], 0)
        self.assertEqual(self.manifest["dependency_cache"]["lockfile_package_count"], 1)
        self.assertEqual(
            self.manifest["build_environment"]["SOURCE_DATE_EPOCH"], "1760313600"
        )
        self.assertEqual(
            self.manifest["build_environment"]["CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER"],
            str(self.host.cc),
        )
        self.assertEqual(len(self.manifest["native_build_commands"]), 9)
        self.assertEqual(
            self.manifest["chain_digest"],
            trust_chain.compute_chain_digest(self.manifest),
        )

        summary = self.host.validate(self.manifest)
        self.assertEqual(summary["status"], "pass")
        self.assertEqual(summary["tool_count"], 9)
        self.assertEqual(summary["chain_digest"], self.manifest["chain_digest"])
        self.assertEqual(summary["pinned_tools"], sorted(trust_chain.REQUIRED_TOOL_ROLES))

    def test_tampered_manifest_and_trusted_host_fail_closed(self) -> None:
        tampered = copy.deepcopy(self.manifest)
        tampered["tools"]["rustc"]["version"] = "tampered"
        with self.assertRaisesRegex(trust_chain.TrustChainError, "chain_digest"):
            self.host.validate(tampered)

        tampered["chain_digest"] = trust_chain.compute_chain_digest(tampered)
        with self.assertRaisesRegex(trust_chain.TrustChainError, "trusted host pin mismatch"):
            self.host.validate(tampered)

        trusted = json.loads(self.host.trusted_host_path.read_text(encoding="utf-8"))
        trusted["tools"]["rustc"]["sha256"] = "0" * 64
        self.host.trusted_host_path.write_text(
            json.dumps(trusted, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        with self.assertRaisesRegex(trust_chain.TrustChainError, "trusted host pin mismatch"):
            self.host.validate(self.manifest)

        trusted = json.loads(self.host.trusted_host_path.read_text(encoding="utf-8"))
        trusted["policy_sha256"] = "1" * 64
        self.host.trusted_host_path.write_text(json.dumps(trusted), encoding="utf-8")
        with self.assertRaisesRegex(trust_chain.TrustChainError, "policy_sha256"):
            self.host.validate(self.manifest)

    def test_repo_input_live_binary_and_schema_drift_fail(self) -> None:
        self.host.write_trusted_host(self.manifest)
        rust_toolchain = self.host.root / "rust-toolchain.toml"
        rust_toolchain.write_text('[toolchain]\nchannel = "nightly"\n', encoding="utf-8")
        with self.assertRaisesRegex(trust_chain.TrustChainError, "repository input drift"):
            self.host.validate(self.manifest)
        rust_toolchain.write_text('[toolchain]\nchannel = "stable"\n', encoding="utf-8")

        live_rustc = self.host.sysroots["stable"] / "bin" / "rustc"
        original = live_rustc.read_bytes()
        live_rustc.write_bytes(original[:-1] + b"X")
        with self.assertRaisesRegex(trust_chain.TrustChainError, "live binary hash drift"):
            self.host.validate(self.manifest)
        live_rustc.write_bytes(original)

        missing_role = copy.deepcopy(self.manifest)
        del missing_role["tools"]["python"]
        missing_role["chain_digest"] = trust_chain.compute_chain_digest(missing_role)
        with self.assertRaisesRegex(trust_chain.TrustChainError, "tools set mismatch"):
            self.host.validate(missing_role)

        bad_inputs = copy.deepcopy(self.manifest)
        bad_inputs["repo_inputs"]["Cargo.lock"] = "0" * 64
        bad_inputs["chain_digest"] = trust_chain.compute_chain_digest(bad_inputs)
        with self.assertRaisesRegex(trust_chain.TrustChainError, "repository input drift"):
            self.host.validate(bad_inputs)

        bad_cache = copy.deepcopy(self.manifest)
        bad_cache["dependency_cache"]["offline"] = False
        bad_cache["chain_digest"] = trust_chain.compute_chain_digest(bad_cache)
        with self.assertRaisesRegex(trust_chain.TrustChainError, "offline"):
            self.host.validate(bad_cache)

        bad_commands = copy.deepcopy(self.manifest)
        bad_commands["native_build_commands"] = []
        bad_commands["chain_digest"] = trust_chain.compute_chain_digest(bad_commands)
        with self.assertRaisesRegex(trust_chain.TrustChainError, "native_build_commands"):
            self.host.validate(bad_commands)

    def test_capture_rejects_identity_cache_and_policy_violations(self) -> None:
        original_probe = self.host.probe

        def wrong_release(cmd):
            output = original_probe(cmd)
            if cmd[0] == str(self.host.rustc_shim) and cmd[1] == "+stable" and cmd[2] == "-Vv":
                return output.replace("release: 1.99.1", "release: 1.99.2")
            return output

        with self.assertRaisesRegex(trust_chain.TrustChainError, "release mismatch"):
            trust_chain.capture_manifest(
                self.host.root,
                self.host.policy_path,
                self.host.pins_path,
                env=self.host.env,
                which=self.host.which,
                probe=wrong_release,
                python_executable=str(self.host.python),
            )

        config = self.host.root / ".cargo" / "config.toml"
        original_config = config.read_text(encoding="utf-8")
        config.write_text("[net]\noffline = false\n", encoding="utf-8")
        with self.assertRaisesRegex(trust_chain.TrustChainError, "offline = true"):
            self.host.capture()
        config.write_text(original_config, encoding="utf-8")

        external_lock = self.host.lock_text + (
            '\n[[package]]\nname = "external"\nversion = "1.0.0"\n'
            'source = "registry+https://example.invalid/index"\n'
        )
        (self.host.root / "Cargo.lock").write_text(external_lock, encoding="utf-8")
        self.host.pins["cargo_dependencies"]["lockfile_sha256"] = trust_chain.sha256_bytes(
            external_lock.encode()
        )
        self.host.pins_path.write_text(json.dumps(self.host.pins), encoding="utf-8")
        with self.assertRaisesRegex(trust_chain.TrustChainError, "external crates"):
            self.host.capture()

    def test_manifest_forgery_pins_identity_and_invoked_path_fail_closed(self) -> None:
        forged_pins = copy.deepcopy(self.host.pins)
        forged_pins["rust_host"]["release"] = "1.99.2"
        self.host.pins = forged_pins
        forged_pins_text = json.dumps(forged_pins, indent=2, sort_keys=True) + "\n"
        self.host.pins_path.write_text(forged_pins_text, encoding="utf-8")
        pins_sha = trust_chain.sha256_file(self.host.pins_path)
        forged_manifest = copy.deepcopy(self.manifest)
        forged_manifest["pins"]["sha256"] = pins_sha
        forged_manifest["repo_inputs"]["build/pins.lock.json"] = pins_sha
        forged_manifest["chain_digest"] = trust_chain.compute_chain_digest(forged_manifest)
        with self.assertRaisesRegex(trust_chain.TrustChainError, "identity mismatch against pins.rust_host"):
            self.host.validate(forged_manifest)

        self.host.pins = copy.deepcopy(self.host.pins)
        self.host.pins["rust_host"]["release"] = self.host.rust_host["release"]
        self.host.pins_path.write_text(
            json.dumps(self.host.pins, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        pins_sha = trust_chain.sha256_file(self.host.pins_path)
        missing_invoked = copy.deepcopy(self.manifest)
        missing_invoked["pins"]["sha256"] = pins_sha
        missing_invoked["repo_inputs"]["build/pins.lock.json"] = pins_sha
        missing_invoked["tools"]["rustc"]["invoked_path"] = str(
            self.host.root / "missing-rustc"
        )
        missing_invoked["chain_digest"] = trust_chain.compute_chain_digest(
            missing_invoked
        )
        with self.assertRaisesRegex(trust_chain.TrustChainError, "invoked binary missing"):
            self.host.validate(missing_invoked)

        bool_counts = copy.deepcopy(self.manifest)
        bool_counts["dependency_cache"]["lockfile_package_count"] = True
        bool_counts["chain_digest"] = trust_chain.compute_chain_digest(bool_counts)
        with self.assertRaisesRegex(trust_chain.TrustChainError, "must be an integer"):
            self.host.validate(bool_counts)

        trusted = json.loads(self.host.trusted_host_path.read_text(encoding="utf-8"))
        trusted["policy_path"] = "toolchain/bootstrap/other_policy.json"
        self.host.trusted_host_path.write_text(
            json.dumps(trusted, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        with self.assertRaisesRegex(trust_chain.TrustChainError, "policy_path"):
            self.host.validate(self.manifest)

    def test_python_patch_version_minimum_and_policy_strictness(self) -> None:
        self.host.pins["python"]["min_version"] = "3.14.0"
        self.host.pins_path.write_text(
            json.dumps(self.host.pins, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        manifest = self.host.capture()
        self.assertEqual(
            manifest["tools"]["python"]["identity"]["min_version"], "3.14.0"
        )

        self.host.pins["python"]["min_version"] = "3.14.3"
        self.host.pins_path.write_text(
            json.dumps(self.host.pins, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        with self.assertRaisesRegex(trust_chain.TrustChainError, "below minimum pinned"):
            self.host.capture()

        bad_policy_cases = [
            (
                lambda p: p["required_roles"].append("unknown.role"),
                "unsupported roles",
            ),
            (
                lambda p: p["repo_inputs"].append("Cargo.lock"),
                "duplicates",
            ),
            (
                lambda p: p.update({"trusted_host_file": "../escape.json"}),
                "safe repository-relative path",
            ),
            (
                lambda p: p["environment"].update({"BAD": "a\0b"}),
                "NUL",
            ),
        ]
        for mutate, expected in bad_policy_cases:
            with self.subTest(expected=expected):
                policy = copy.deepcopy(self.host.policy)
                mutate(policy)
                with self.assertRaisesRegex(trust_chain.TrustChainError, expected):
                    trust_chain.validate_policy(policy)

        malformed_pins = copy.deepcopy(self.host.pins)
        malformed_pins["reproducibility"].pop("fixture_binary")
        with self.assertRaisesRegex(trust_chain.TrustChainError, "fixture_binary"):
            trust_chain.validate_pins(malformed_pins)

    def test_trusted_host_payload_is_deterministic(self) -> None:
        trusted = trust_chain.build_trusted_host(self.manifest)
        second = trust_chain.build_trusted_host(self.host.capture())
        self.assertEqual(trusted, second)
        self.assertEqual(trusted["task"], "COMPILER")
        self.assertEqual(trusted["host"], "aarch64-apple-darwin")
        self.assertEqual(set(trusted["tools"]), set(trust_chain.REQUIRED_TOOL_ROLES))
        self.assertEqual(
            trusted["policy_sha256"], trust_chain.sha256_file(self.host.policy_path)
        )
        trust_chain.validate_trusted_host_schema(trusted)
        bad = copy.deepcopy(trusted)
        bad["tools"]["rustc"]["sha256"] = "xyz"
        with self.assertRaisesRegex(trust_chain.TrustChainError, "sha256"):
            trust_chain.validate_trusted_host_schema(bad)


if __name__ == "__main__":
    unittest.main()
