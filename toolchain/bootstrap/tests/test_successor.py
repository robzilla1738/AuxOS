"""Positive and negative tests for the successor compiler seed and bytecode VM."""

from __future__ import annotations

import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

TESTS_DIR = Path(__file__).resolve().parent
BOOTSTRAP_DIR = TESTS_DIR.parent
REPO_ROOT = BOOTSTRAP_DIR.parents[1]
SUCCESSOR_PY = BOOTSTRAP_DIR / "successor.py"
EXAMPLE = BOOTSTRAP_DIR / "examples" / "successor_program.succ"
sys.path.insert(0, str(BOOTSTRAP_DIR))

import successor  # noqa: E402


def run_ok(source: str | bytes, *, max_steps: int = successor.DEFAULT_MAX_STEPS) -> int:
    bytecode = successor.compile_source(source)
    outcome = successor.execute_bytecode(bytecode, max_steps=max_steps)
    return int(outcome["result"])


class SuccessorCompilerTests(unittest.TestCase):
    def test_example_compiles_deterministically_and_executes(self) -> None:
        source_bytes = EXAMPLE.read_bytes()
        first = successor.compile_source(source_bytes)
        second = successor.compile_source(source_bytes)
        self.assertEqual(first, second)
        self.assertEqual(first[:8], successor.MAGIC)
        decoded = successor.decode_bytecode(first)
        self.assertEqual(decoded.version, successor.FORMAT_VERSION)
        self.assertEqual(
            [info.name for info in decoded.functions], ["gcd", "sum_to", "main"]
        )
        self.assertEqual(decoded.functions[2].arity, 0)
        self.assertEqual(decoded.source_sha256, bytes.fromhex(successor.sha256_bytes(source_bytes)))
        outcome = successor.execute_bytecode(first)
        self.assertEqual(outcome["result"], 6055)
        self.assertEqual(outcome["entry"], "main")
        self.assertGreater(outcome["steps"], 0)
        self.assertGreater(outcome["functions"], 0)

    def test_language_semantics_recursion_scopes_precedence_and_short_circuit(self) -> None:
        factorial = """
        fn fact(n: i64) -> i64 {
            if (n <= 1) { return 1; } else { return n * fact(n - 1); }
        }
        fn main() -> i64 { return fact(10); }
        """
        self.assertEqual(run_ok(factorial), 3628800)

        scopes = """
        fn main() -> i64 {
            let x = 1;
            if (1) { let x = 9; x = 10; } else { x = 99; }
            while (x < 4) { x = x + 1; }
            return x;
        }
        """
        self.assertEqual(run_ok(scopes), 4)

        precedence = """
        fn main() -> i64 {
            let a = 1 + 2 * 3;
            let b = (1 + 2) * 3;
            let c = a == 7 && b == 9 && (4 - 2) < 3 && !0;
            return a * 1000 + b * 10 + c;
        }
        """
        self.assertEqual(run_ok(precedence), 7091)

        short_circuit = """
        fn main() -> i64 {
            let a = 0 && (1 / 0);
            let b = 1 || (1 / 0);
            let c = (0 || 1) && (1 && 1);
            return a + b * 10 + c * 100;
        }
        """
        self.assertEqual(run_ok(short_circuit), 110)

    def test_i64_wrapping_and_division_semantics(self) -> None:
        arithmetic = """
        fn main() -> i64 {
            let overflow = 9223372036854775807 + 1;
            let negative = 0 - overflow;
            let q = (0 - 7) / 2;
            let r = (0 - 7) % 2;
            if (overflow == negative) { return 1; }
            if (q == (0 - 3) && r == (0 - 1)) { return 2; }
            return 0;
        }
        """
        self.assertEqual(run_ok(arithmetic), 1)
        self.assertEqual(
            run_ok("fn main() -> i64 { return -9223372036854775808; }"),
            -(1 << 63),
        )

        division = """
        fn main() -> i64 {
            let q = (0 - 7) / 2;
            let r = (0 - 7) % 2;
            if (q == (0 - 3) && r == (0 - 1)) { return 1; }
            return 0;
        }
        """
        self.assertEqual(run_ok(division), 1)

    def test_compile_errors_reject_invalid_sources(self) -> None:
        cases = [
            ("fn main( -> i64 {}", "expected identifier"),
            ("fn other() -> i64 { return 0; }", "entry function 'main' not found"),
            ("fn main() -> i64 { return 0; } fn main() -> i64 { return 1; }", "duplicate function"),
            (
                "fn helper(a: i64, a: i64) -> i64 { return a; } "
                "fn main() -> i64 { return 0; }",
                "duplicate parameter",
            ),
            (
                "fn main() -> i64 { let x = 1; let x = 2; return x; }",
                "duplicate local variable",
            ),
            ("fn main() -> i64 { return missing; }", "unknown variable"),
            ("fn main() -> i64 { return missing(); }", "unknown function"),
            ("fn helper(a: i64) -> i64 { return a; } fn main() -> i64 { return helper(); }", "expects 1 arguments"),
            ("fn main(x: i64) -> i64 { return x; }", "must take zero parameters"),
            ("fn main() -> i64 { let x: i64 = 1; return x; }", "expected '='"),
            ("fn main() -> bool { return 0; }", "only i64 return types"),
            ("fn main() -> i64 { return 9223372036854775808; }", "out of i64 range"),
            ("fn main() -> i64 { return " + "9" * 5000 + "; }", "out of i64 range"),
            ("fn main() -> i64 { return ²; }", "unexpected character"),
            ("fn main() -> i64 { return ٣; }", "unexpected character"),
            ("fn main() -> i64 { return \"bad\"; }", "unexpected character"),
        ]
        for source, expected in cases:
            with self.subTest(source=source):
                with self.assertRaises(successor.CompileError) as context:
                    successor.compile_source(source)
                self.assertIn(expected, str(context.exception))

        with self.assertRaisesRegex(successor.CompileError, "valid UTF-8"):
            successor.compile_source(b"\xff\xfe")

    def test_vm_errors_and_malformed_bytecode_fail_closed(self) -> None:
        div_zero = successor.compile_source("fn main() -> i64 { return 1 / 0; }")
        with self.assertRaisesRegex(successor.VmError, "division by zero"):
            successor.execute_bytecode(div_zero)
        mod_zero = successor.compile_source("fn main() -> i64 { return 1 % 0; }")
        with self.assertRaisesRegex(successor.VmError, "modulo by zero"):
            successor.execute_bytecode(mod_zero)
        loop = successor.compile_source("fn main() -> i64 { while (1) { } return 0; }")
        with self.assertRaisesRegex(successor.VmError, "step limit exceeded"):
            successor.execute_bytecode(loop, max_steps=100)
        with self.assertRaisesRegex(successor.VmError, "max_steps must be positive"):
            successor.execute_bytecode(div_zero, max_steps=0)
        with self.assertRaisesRegex(successor.VmError, "max_stack_values must be positive"):
            successor.execute_bytecode(div_zero, max_stack_values=0)
        with self.assertRaisesRegex(successor.VmError, "max_call_depth must be positive"):
            successor.execute_bytecode(div_zero, max_call_depth=0)

        recursive = successor.compile_source(
            "fn rec() -> i64 { return rec(); } "
            "fn main() -> i64 { return rec(); }"
        )
        with self.assertRaisesRegex(successor.VmError, "call depth limit exceeded"):
            successor.execute_bytecode(
                recursive, max_steps=1000, max_call_depth=16
            )

        code = (
            bytes([successor.OP_CONST])
            + struct.pack("<q", 0)
            + bytes([successor.OP_JMP])
            + struct.pack("<I", 0)
        )
        header = successor.MAGIC + struct.pack("<I", 1) + b"\x00" * 32 + struct.pack(
            "<III", 1, len(code), 0
        )
        table = struct.pack("<H", 4) + b"main" + struct.pack("<HHI", 0, 0, 0)
        with self.assertRaisesRegex(successor.VmError, "operand stack limit exceeded"):
            successor.execute_bytecode(
                header + table + code, max_steps=1000, max_stack_values=32
            )

        valid = successor.compile_source(EXAMPLE.read_bytes())
        truncations = [b"", valid[:10], valid[:-1], valid + b"\x00"]
        for corrupted in truncations:
            with self.subTest(length=len(corrupted)):
                with self.assertRaises(successor.VmError):
                    successor.execute_bytecode(corrupted)
        bad_magic = bytearray(valid)
        bad_magic[0] = ord("X")
        with self.assertRaisesRegex(successor.VmError, "magic"):
            successor.execute_bytecode(bytes(bad_magic))
        bad_version = bytearray(valid)
        struct.pack_into("<I", bad_version, 8, 999)
        with self.assertRaisesRegex(successor.VmError, "version"):
            successor.execute_bytecode(bytes(bad_version))

        header = successor.MAGIC + struct.pack("<I", 1) + b"\x00" * 32 + struct.pack(
            "<III", 1, 1, 0
        )
        table = struct.pack("<H", 4) + b"main" + struct.pack("<HHI", 0, 0, 0)
        with self.assertRaisesRegex(successor.VmError, "unknown opcode"):
            successor.execute_bytecode(header + table + b"\xff")

    def test_cli_build_run_and_error_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-successor-cli-") as tmp:
            root = Path(tmp)
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONHASHSEED": "0",
                "LC_ALL": "C",
            }
            outputs = []
            for label, source_subdir in (("a", "short"), ("b", "much-longer-source-dir")):
                source_dir = root / f"src-{source_subdir}"
                source_dir.mkdir(parents=True)
                source_copy = source_dir / "program.succ"
                source_copy.write_bytes(EXAMPLE.read_bytes())
                output = root / f"out-{label}.succbc"
                build = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        str(SUCCESSOR_PY),
                        "build",
                        "--source",
                        str(source_copy),
                        "--output",
                        str(output),
                    ],
                    cwd=REPO_ROOT,
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(build.returncode, 0, build.stderr)
                self.assertIn("SUCCESSOR_BUILD status=ok", build.stdout)
                outputs.append(output.read_bytes())
            self.assertEqual(outputs[0], outputs[1])

            run = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(SUCCESSOR_PY),
                    "run",
                    "--input",
                    str(root / "out-a.succbc"),
                ],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn("SUCCESSOR_RUN status=ok", run.stdout)
            self.assertIn("result=6055", run.stdout)

            missing = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(SUCCESSOR_PY),
                    "build",
                    "--source",
                    str(root / "absent.succ"),
                    "--output",
                    str(root / "x.succbc"),
                ],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn("error:", missing.stderr)

            bad_run = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(SUCCESSOR_PY),
                    "run",
                    "--input",
                    str(root / "absent.succbc"),
                ],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(bad_run.returncode, 0)
            self.assertIn("error:", bad_run.stderr)


if __name__ == "__main__":
    unittest.main()
