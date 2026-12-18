#!/usr/bin/env python3
r"""Build the offline AuxOS VM preview artifacts into one directory.

Single command (run from the repository root, Python 3.10+ stdlib only):

    python3 -B build/build_vm_preview.py \
      --out-dir target/vm-preview \
      --rune-source /path/to/pinned-rune \
      --bytemuck-source /path/to/bytemuck-1.25.2

Steps, all offline:
1. Stage and build the unprivileged ``auxos-vm-desktop`` userspace ELF with
   ``runtime/auxos/tools/build_port.py``.
2. Build the production UEFI loader (``auxos-uefi-loader``) with ``cargo +stable``
   from ``boot/``.
3. Build the freestanding kernel (``auxos-boot-kernel``) with feature
   ``vm-preview`` and ``AUXOS_VM_USER_ELF`` pointing at the runtime ELF, using
   ``cargo +nightly`` with ``build-std`` from ``boot/``.
4. Package the deterministic raw GPT/FAT32 disk image and El Torito EFI ISO with
   ``build/vm_image.py`` and write ``report.json``.

Artifacts in ``--out-dir`` (default ``target/vm-preview``, relative paths resolve
against the repository root):

- ``auxos-vm-desktop.elf`` and ``port-build.json``
- ``target/x86_64-unknown-uefi/release/auxos-uefi-loader.efi``
- ``target/x86_64-unknown-none/release/auxos-boot-kernel``
- ``auxos-vm-preview.img``
- ``auxos-vm-preview.iso`` (unless ``--no-iso``)
- ``report.json`` (``auxos.vm_image.report.v1``)

Requirements: pinned Rust ``stable`` and ``nightly`` toolchains on ``PATH``, a
pinned Rune checkout and bytemuck 1.25.2 source (via flags, ``AUXOS_VENDOR_DIR``,
or the offline cargo caches used by ``build_port.py``). This only builds a
VM-only developer preview; it makes no physical-hardware claim.
"""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys


REPO_ROOT = Path(__file__).resolve().parents[1]
BOOT_DIR = REPO_ROOT / "boot"
BUILD_PORT = REPO_ROOT / "runtime" / "auxos" / "tools" / "build_port.py"
VM_IMAGE = REPO_ROOT / "build" / "vm_image.py"
LOADER_REL = Path("x86_64-unknown-uefi/release/auxos-uefi-loader.efi")
KERNEL_REL = Path("x86_64-unknown-none/release/auxos-boot-kernel")


class BuildError(Exception):
    """A concise, user-facing build failure."""


def repo_path(value: Path) -> Path:
    value = Path(value).expanduser()
    if not value.is_absolute():
        value = REPO_ROOT / value
    return value.resolve()


def run(cmd: list[str], cwd: Path, env: dict[str, str] | None = None) -> None:
    display = " ".join(shlex.quote(part) for part in cmd)
    try:
        subprocess.run(cmd, cwd=cwd, env=env, check=True)
    except FileNotFoundError as exc:
        raise BuildError(f"required executable not found: {cmd[0]} (run from a shell with it on PATH)") from exc
    except subprocess.CalledProcessError as exc:
        raise BuildError(f"command failed with exit code {exc.returncode}: {display}") from exc


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def require_file(path: Path, label: str) -> None:
    if not path.is_file():
        raise BuildError(f"missing {label}: {path}")


def require_dir(path: Path, label: str) -> None:
    if not path.is_dir():
        raise BuildError(f"{label} is not a directory: {path}")


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__doc__.splitlines()[0],
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__.split("\n\n", 1)[1],
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("target/vm-preview"),
        help="Output directory (default: target/vm-preview, relative to repo root)",
    )
    parser.add_argument(
        "--rune-source",
        type=Path,
        default=None,
        help="Pinned Rune checkout override passed to build_port.py",
    )
    parser.add_argument(
        "--bytemuck-source",
        type=Path,
        default=None,
        help="Pinned bytemuck 1.25.2 source override passed to build_port.py",
    )
    parser.add_argument(
        "--rune-vendor-dir",
        type=Path,
        default=None,
        help="Vendor directory passed to build_port.py as AUXOS_VENDOR_DIR",
    )
    parser.add_argument(
        "--skip-runtime",
        action="store_true",
        help="Reuse existing OUT/auxos-vm-desktop.elf instead of running build_port.py",
    )
    parser.add_argument(
        "--no-iso",
        action="store_true",
        help="Build only the raw GPT/FAT32 disk image, skipping the ISO9660 image",
    )
    return parser.parse_args(argv)


def preflight(args: argparse.Namespace, out_dir: Path) -> None:
    require_file(BUILD_PORT, "runtime build tool")
    require_file(VM_IMAGE, "VM image packager")
    require_file(BOOT_DIR / "Cargo.toml", "boot workspace manifest")

    if shutil.which("cargo") is None:
        raise BuildError("required prerequisite 'cargo' not found on PATH; install rustup/cargo or prepend it to PATH")

    if args.rune_source is not None:
        require_dir(repo_path(args.rune_source), "--rune-source")
    if args.bytemuck_source is not None:
        require_dir(repo_path(args.bytemuck_source), "--bytemuck-source")
    if args.rune_vendor_dir is not None:
        require_dir(repo_path(args.rune_vendor_dir), "--rune-vendor-dir")

    user_elf = out_dir / "auxos-vm-desktop.elf"
    if args.skip_runtime:
        require_file(user_elf, "runtime ELF for --skip-runtime (omit --skip-runtime to build it)")


def build_runtime(args: argparse.Namespace, out_dir: Path) -> None:
    env = os.environ.copy()
    cmd = [
        sys.executable,
        "-B",
        str(BUILD_PORT),
        "--bin",
        "auxos-vm-desktop",
        "--work-dir",
        str(out_dir / "stage"),
        "--target-dir",
        str(out_dir / "user-target"),
        "--output",
        str(out_dir / "auxos-vm-desktop.elf"),
        "--report",
        str(out_dir / "port-build.json"),
    ]
    if args.rune_source is not None:
        cmd.extend(["--rune-source", str(repo_path(args.rune_source))])
    if args.bytemuck_source is not None:
        cmd.extend(["--bytemuck-source", str(repo_path(args.bytemuck_source))])
    if args.rune_vendor_dir is not None:
        env["AUXOS_VENDOR_DIR"] = str(repo_path(args.rune_vendor_dir))

    try:
        run(cmd, cwd=REPO_ROOT, env=env)
    except BuildError as exc:
        raise BuildError(
            f"{exc}\nhint: provide --rune-source/--rune-vendor-dir and --bytemuck-source "
            "(or AUXOS_VENDOR_DIR) for the pinned Rune checkout and bytemuck 1.25.2"
        ) from exc

    require_file(out_dir / "auxos-vm-desktop.elf", "runtime ELF")


def build_boot(out_dir: Path) -> tuple[Path, Path]:
    target_dir = out_dir / "target"
    run(
        [
            "cargo",
            "+stable",
            "build",
            "-p",
            "auxos-uefi-loader",
            "--target",
            "x86_64-unknown-uefi",
            "--release",
            "--offline",
            "--locked",
            "--target-dir",
            str(target_dir),
        ],
        cwd=BOOT_DIR,
    )

    env = os.environ.copy()
    env["AUXOS_VM_USER_ELF"] = str(out_dir / "auxos-vm-desktop.elf")
    run(
        [
            "cargo",
            "+nightly",
            "build",
            "-p",
            "auxos-boot-kernel",
            "--features",
            "vm-preview",
            "-Z",
            "build-std=core,compiler_builtins",
            "-Z",
            "build-std-features=compiler-builtins-mem",
            "--target",
            "x86_64-unknown-none",
            "--release",
            "--offline",
            "--locked",
            "--target-dir",
            str(target_dir),
        ],
        cwd=BOOT_DIR,
        env=env,
    )

    loader = target_dir / LOADER_REL
    kernel = target_dir / KERNEL_REL
    require_file(loader, "UEFI loader output")
    require_file(kernel, "kernel ELF output")
    return loader, kernel


def package_images(args: argparse.Namespace, out_dir: Path, loader: Path, kernel: Path) -> None:
    cmd = [
        sys.executable,
        "-B",
        str(VM_IMAGE),
        "--loader",
        str(loader),
        "--kernel",
        str(kernel),
        "--raw",
        str(out_dir / "auxos-vm-preview.img"),
        "--report",
        str(out_dir / "report.json"),
    ]
    desktop_elf = out_dir / "auxos-vm-desktop.elf"
    if desktop_elf.is_file():
        # Ship the unprivileged desktop ELF inside the AuxFS data partition so the kernel
        # loads the app from disk (raw image) and falls back to the embedded copy (ISO).
        cmd.extend(["--auxfs-file", f"desktop.elf={desktop_elf}"])
    if not args.no_iso:
        cmd.extend(["--iso", str(out_dir / "auxos-vm-preview.iso")])
    run(cmd, cwd=REPO_ROOT)


def report_artifacts(out_dir: Path, *, include_iso: bool) -> None:
    artifacts = [
        out_dir / "auxos-vm-desktop.elf",
        out_dir / "port-build.json",
        out_dir / "target" / LOADER_REL,
        out_dir / "target" / KERNEL_REL,
        out_dir / "auxos-vm-preview.img",
    ]
    if include_iso:
        artifacts.append(out_dir / "auxos-vm-preview.iso")
    artifacts.append(out_dir / "report.json")

    print(f"VM preview artifacts in {out_dir}:")
    for path in artifacts:
        if not path.is_file():
            continue
        print(f"  {path} sha256={sha256_file(path)}")


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    out_dir = repo_path(args.out_dir)
    try:
        preflight(args, out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        if not args.skip_runtime:
            build_runtime(args, out_dir)
        loader, kernel = build_boot(out_dir)
        package_images(args, out_dir, loader, kernel)
        report_artifacts(out_dir, include_iso=not args.no_iso)
    except BuildError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
