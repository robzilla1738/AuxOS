#!/usr/bin/env python3
"""Stage pinned Rune lower-layer crates and build the AuxOS PORT userspace ELF.

The root AuxOS workspace stays dependency-free. This tool copies the pinned Rune subset
(rev 4c14c01bdb1f54414f6956e2702d1a62677fbc49) plus the pinned bytemuck 1.25.2 crate into an
isolated staged workspace, applies the documented no_std/std-shim patches, builds offline for the
custom `x86_64-auxos-user` target with build-std core+alloc, verifies the pinned source trees,
and copies the resulting ELF to `--output`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
PINNED_RUNE_REV = "4c14c01bdb1f54414f6956e2702d1a62677fbc49"
PINNED_RUNE_TREE_SHA256 = "4217aaaa410bca2d776e1353005f956b71b27c7e216f16dc7430a67ff436a0cb"
PINNED_BYTEMUCK_VERSION = "1.25.2"
PINNED_BYTEMUCK_TREE_SHA256 = "acaed5f414ea237b5473886422898dba1962b115b422cbe15fb6adb1c3ce3801"

RUNE: Path = Path()
AUX: Path = Path()

SELECTED = [
    'rune-alloc', 'rune-core', 'rune-deflate', 'rune-unicode', 'rune-json',
    'rune-font', 'rune-text-types', 'rune-svg', 'rune-shape', 'rune-motion',
    'rune-paint', 'rune-image', 'rune-text-fonts', 'rune-text-raster',
    'rune-text', 'rune-cpu-boot', 'rune-justify', 'rune-layout', 'rune-sha',
    'rune-vector', 'rune-libm', 'rune-objc', 'rune-win32',
]

# crates that must not be copied into the staged workspace dependency table? all selected copied

def copy_clean(src: Path, dst: Path):
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns('target', '__pycache__', '*.pyc', 'tests', 'examples', 'benches'))

def toml_dump(data: dict) -> str:
    out = []
    def fmt_key(k):
        if re.match(r'^[A-Za-z0-9_-]+$', k):
            return k
        return json.dumps(k)
    def fmt_val(v):
        if isinstance(v, bool):
            return 'true' if v else 'false'
        if isinstance(v, int):
            return str(v)
        if isinstance(v, float):
            return repr(v)
        if isinstance(v, str):
            return json.dumps(v)
        if isinstance(v, list):
            return '[' + ', '.join(fmt_val(x) for x in v) + ']'
        if isinstance(v, dict):
            return '{ ' + ', '.join(f'{fmt_key(k)} = {fmt_val(val)}' for k, val in v.items()) + ' }'
        raise TypeError(type(v))
    def is_aot(v):
        return isinstance(v, list) and len(v) > 0 and all(isinstance(x, dict) for x in v)
    def is_table(v):
        return isinstance(v, dict)
    def emit_table(prefix, table):
        scalars = {k:v for k,v in table.items() if not is_table(v) and not is_aot(v)}
        if not prefix and not scalars:
            pass
        if prefix and scalars:
            out.append(f'[{prefix}]')
        elif prefix and not scalars:
            # still declare empty table
            out.append(f'[{prefix}]')
        for k,v in scalars.items():
            out.append(f'{fmt_key(k)} = {fmt_val(v)}')
        if scalars:
            out.append('')
        for k,v in table.items():
            if is_table(v):
                emit_table(f'{prefix}.{fmt_key(k)}' if prefix else fmt_key(k), v)
            elif is_aot(v):
                for item in v:
                    header = f'[[{prefix}.{fmt_key(k)}]]' if prefix else f'[[{fmt_key(k)}]]'
                    out.append(header)
                    for ik,iv in item.items():
                        out.append(f'{fmt_key(ik)} = {fmt_val(iv)}')
                    out.append('')
    emit_table('', data)
    return '\n'.join(out).rstrip() + '\n'

def cfg_matches(cfg: str) -> bool:
    # target_os = none, target_arch = x86_64, no target_family
    c = cfg.replace(' ', '')
    if 'not(all(target_arch="wasm32"' in c:
        return True
    if 'not(any(target_arch="arm"' in c:
        return True
    # host-specific positive cfgs do not match
    for tok in ('wasm32', 'unix', 'windows', 'apple', 'macos', 'ios', 'android', 'linux', 'freebsd', 'netbsd', 'openbsd', 'target_os="windows"'):
        if tok in c:
            return False
    return False

def patch_manifest(path: Path, name: str, known_members: dict[str, str], dummy_dir: Path, workspace_refs: set[str]):
    data = tomllib.loads(path.read_text())
    # remove tests/benches/examples/bin/lib? keep lib maybe
    for section in ('test', 'bench', 'example', 'bin', 'dev-dependencies'):
        data.pop(section, None)
    # clean target sections
    tgt = data.get('target')
    if isinstance(tgt, dict):
        keep = {}
        for cfg, body in tgt.items():
            if not isinstance(body, dict):
                continue
            if cfg_matches(cfg):
                body.pop('dev-dependencies', None)
                # keep only needed deps? leave, then normalize deps
                keep[cfg] = body
        if keep:
            data['target'] = keep
        else:
            data.pop('target', None)
    # walk dependency tables and normalize
    def normalize_deps(tbl: dict | None):
        if not tbl:
            return
        for dep_name in list(tbl.keys()):
            spec = tbl[dep_name]
            if isinstance(spec, str):
                spec = {'version': spec}
            elif not isinstance(spec, dict):
                continue
            if spec.get('workspace'):
                workspace_refs.add(dep_name)
                for feat in spec.get('features', []) or []:
                    DUMMY_FEATURES.setdefault(dep_name, set()).add(str(feat))
                tbl[dep_name] = spec
                continue
            if 'path' in spec:
                # path relative inside Rune checkout; map if known
                if dep_name in known_members:
                    rel = os.path.relpath(AUX / known_members[dep_name], path.parent)
                    spec = {'path': rel, **{k:v for k,v in spec.items() if k != 'path'}}
                    tbl[dep_name] = spec
                continue
            # direct version dependency (external or optional)
            if dep_name in known_members:
                spec.pop('version', None)
                spec['path'] = os.path.relpath(AUX / known_members[dep_name], path.parent)
                tbl[dep_name] = spec
            else:
                # create dummy crate for resolution (never enabled/compiled)
                dpath = create_dummy(dummy_dir, dep_name, spec.get('version', '0.0.1'))
                for feat in spec.get('features', []) or []:
                    DUMMY_FEATURES.setdefault(dep_name, set()).add(str(feat))
                spec.pop('version', None)
                spec['path'] = os.path.relpath(AUX / dpath, path.parent)
                tbl[dep_name] = spec
    normalize_deps(data.get('dependencies'))
    for body in (data.get('target') or {}).values():
        normalize_deps(body.get('dependencies'))
    # strip feature references to optional deps removed with host target sections
    dep_names = set((data.get('dependencies') or {}).keys())
    for cfg_body in (data.get('target') or {}).values():
        dep_names.update((cfg_body.get('dependencies') or {}).keys())
    feats = data.get('features')
    if isinstance(feats, dict):
        for fname, entries in list(feats.items()):
            if isinstance(entries, list):
                feats[fname] = [e for e in entries if not (isinstance(e, str) and e.startswith('dep:') and e[4:] not in dep_names)]
    if isinstance(feats, dict):
        for entries in feats.values():
            if isinstance(entries, list):
                for e in entries:
                    if isinstance(e, str) and '/' in e and not e.startswith('dep:'):
                        dn, ft = e.split('/', 1)
                        if dn in DUMMY_FEATURES:
                            DUMMY_FEATURES[dn].add(ft)
    data.setdefault('dependencies', {})['std'] = {
        'package': 'auxos-user-std',
        'path': os.path.relpath(AUX / 'std-shim', path.parent),
    }
    # rewrite
    path.write_text(toml_dump(data))

DUMMY_FEATURES: dict[str, set[str]] = {}

def create_dummy(dummy_dir: Path, name: str, version: str) -> str:
    safe = re.sub(r'[^A-Za-z0-9_-]', '_', name)
    if re.match(r'^\d+$', version):
        version = version + '.0.0'
    elif re.match(r'^\d+\.\d+$', version):
        version = version + '.0'
    elif not re.match(r'^\d+\.\d+\.\d+', version):
        version = '0.0.1'
    d = dummy_dir / safe
    if not (d / 'Cargo.toml').exists():
        (d / 'src').mkdir(parents=True, exist_ok=True)
        (d / 'Cargo.toml').write_text(f'[package]\nname = "{name}"\nversion = "{version}"\nedition = "2021"\n\n[lib]\npath = "src/lib.rs"\n')
        (d / 'src/lib.rs').write_text('#![no_std]\n')
    DUMMY_FEATURES.setdefault(name, set())
    return f'deps/dummies/{safe}'

def find_insert_index(lines):
    i = 0
    in_block_doc = False
    depth = 0
    while i < len(lines):
        st = lines[i].strip()
        if in_block_doc:
            if '*/' in st:
                in_block_doc = False
            i += 1
            continue
        if depth > 0:
            depth += st.count('[') + st.count('(') - st.count(']') - st.count(')')
            i += 1
            continue
        if not st or st.startswith('//'):
            i += 1
            continue
        if st.startswith('/*!'):
            if '*/' not in st:
                in_block_doc = True
            i += 1
            continue
        if st.startswith('#!['):
            depth = st.count('[') + st.count('(') - st.count(']') - st.count(')')
            i += 1
            continue
        break
    return i

def patch_sources(crate_dir: Path):
    import_line = '#[allow(unused_imports)]\nuse std::prelude::v1::*;\n#[allow(unused_imports)]\nuse std::float_ext::FloatExt as _;\n'
    inline_import = '#[allow(unused_imports)]\nuse std::prelude::v1::*;\n#[allow(unused_imports)]\nuse std::float_ext::FloatExt as _;\n'
    mod_open = re.compile(r'^(\s*)(?:pub(?:\([^)]*\))?\s+)?mod\s+[A-Za-z_][A-Za-z0-9_]*\s*\{\s*$')
    for rs in sorted(crate_dir.rglob('*.rs')):
        try:
            s = rs.read_text()
        except UnicodeDecodeError:
            continue
        if not s.strip():
            continue
        lines = s.splitlines(keepends=True)
        if 'use std::float_ext::FloatExt' not in s:
            i = find_insert_index(lines)
            lines.insert(i, import_line)
        out = []
        for line in lines:
            out.append(line)
            m = mod_open.match(line)
            if m:
                indent = m.group(1) + '    '
                for extra in ('#[allow(unused_imports)]', 'use std::prelude::v1::*;', '#[allow(unused_imports)]', 'use std::float_ext::FloatExt as _;'):
                    out.append(indent + extra + '\n')
        rs.write_text(''.join(out))
    lib = crate_dir / 'src/lib.rs'
    if not lib.is_file():
        return
    s = lib.read_text()
    def insert_after_inner(text, text_to_insert, needle):
        if needle in text:
            return text
        ls = text.splitlines(keepends=True)
        idx = find_insert_index(ls)
        ls.insert(idx, text_to_insert)
        return ''.join(ls)
    if not re.search(r'#!\[[^\n]*no_std', s):
        s = insert_after_inner(s, '#![no_std]\n', '#![no_std]')
    if 'feature(arbitrary_self_types)' not in s:
        s = insert_after_inner(s, '#![feature(arbitrary_self_types)]\n', 'feature(arbitrary_self_types)')
    if re.search(r'^\s*extern crate alloc;\s*$', s, re.M):
        if not re.search(r'#\[macro_use\]\s*\nextern crate alloc;', s):
            s = re.sub(r'(?<!\[macro_use\]\n)^(\s*)extern crate alloc;', r'\1#[macro_use]\n\1extern crate alloc;', s, flags=re.M)
    else:
        s = insert_after_inner(s, '#[macro_use]\nextern crate alloc;\n', 'extern crate alloc;')
    if re.search(r'^\s*extern crate std;\s*$', s, re.M):
        if not re.search(r'#\[macro_use\]\s*\nextern crate std;', s):
            s = re.sub(r'(?<!\[macro_use\]\n)^(\s*)extern crate std;', r'\1#[macro_use]\n\1extern crate std;', s, flags=re.M)
    else:
        s = insert_after_inner(s, '#[macro_use]\nextern crate std;\n', 'extern crate std;')
    lib.write_text(s)

def patch_extra(crate_dir: Path):
    if crate_dir.name == 'rune-text-raster':
        lanes = crate_dir / 'src/outline/lanes.rs'
        t = lanes.read_text()
        t = t.replace('f32::sqrt', '<f32 as std::float_ext::FloatExt>::sqrt')
        lanes.write_text(t)
    if crate_dir.name == 'rune-text-fonts':
        sf = crate_dir / 'src/fonts/system_fonts.rs'
        t = sf.read_text()
        marker = 'pub use dirs::system_font_files;'
        stub = '''#[cfg(not(any(
    target_arch = "wasm32",
    target_os = "android",
    target_vendor = "apple",
    windows,
    unix
)))]
mod platform {
    use super::installed::RawFamily;
    use std::vec::Vec;
    pub fn family_files(_: &[&str]) -> Vec<std::path::PathBuf> { Vec::new() }
    pub fn fallback_family_files(_: &[char], _: Option<&str>) -> Vec<std::path::PathBuf> { Vec::new() }
    pub fn installed_families() -> Vec<RawFamily> { Vec::new() }
    pub fn prewarm() {}
    pub fn try_cached_family_files(_: &[&str]) -> Option<Vec<std::path::PathBuf>> { None }
    pub fn try_cached_fallback_family_files(_: &[char], _: Option<&str>) -> Option<Vec<std::path::PathBuf>> { None }
    pub fn primary_mono_file(_: &[&str]) -> Option<std::path::PathBuf> { None }
}

'''
        if marker in t and 'mod platform {' not in t.split(marker)[1]:
            t = t.replace(marker, stub + marker, 1)
        sf.write_text(t)
        inst = crate_dir / 'src/fonts/system_fonts/installed.rs'
        t = inst.read_text()
        old = """    #[cfg(any(target_vendor = "apple", target_os = "android"))]
    {
        select_family_face_from_paths(name, super::platform::family_files(&[name]))
    }
}"""
        new = """    #[cfg(any(target_vendor = "apple", target_os = "android"))]
    {
        select_family_face_from_paths(name, super::platform::family_files(&[name]))
    }
    #[cfg(not(any(
        windows,
        target_vendor = "apple",
        target_os = "android",
        all(unix, not(target_vendor = "apple"), not(target_os = "android"))
    )))]
    {
        let _ = name;
        None
    }
}"""
        if old in t:
            t = t.replace(old, new, 1)
        inst.write_text(t)



def tree_hash(root: Path) -> str:
    """Deterministic SHA-256 over copied source files (same ignore set as `copy_clean`)."""
    ignore_dirs = {"target", "__pycache__", "tests", "examples", "benches"}
    digest = hashlib.sha256()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(name for name in dirnames if name not in ignore_dirs)
        for filename in sorted(filenames):
            if filename.endswith(".pyc"):
                continue
            path = Path(dirpath) / filename
            rel = path.relative_to(root).as_posix()
            digest.update(rel.encode("utf-8"))
            digest.update(b"\0")
            digest.update(path.read_bytes())
            digest.update(b"\0")
    return digest.hexdigest()


def combined_rune_tree_hash(rune_root: Path) -> str:
    digest = hashlib.sha256()
    for crate in SELECTED:
        crate_hash = tree_hash(rune_root / "crates" / crate)
        digest.update(crate.encode("utf-8") + b"\0" + crate_hash.encode("ascii") + b"\n")
    return digest.hexdigest()


def validate_rune_root(rune_root: Path) -> dict:
    if not (rune_root / "Cargo.toml").is_file() or not (rune_root / "crates").is_dir():
        raise SystemExit(f"Rune source root is not a Rune workspace: {rune_root}")
    actual = combined_rune_tree_hash(rune_root)
    if actual != PINNED_RUNE_TREE_SHA256:
        raise SystemExit(
            "Rune source tree does not match pinned rev "
            f"{PINNED_RUNE_REV}: expected {PINNED_RUNE_TREE_SHA256}, got {actual}"
        )
    git_rev = None
    if (rune_root / ".git").exists():
        result = subprocess.run(
            ["git", "-C", str(rune_root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
        )
        if result.returncode == 0:
            git_rev = result.stdout.strip()
            if git_rev != PINNED_RUNE_REV:
                raise SystemExit(
                    f"Rune git checkout is at {git_rev}, expected pinned rev {PINNED_RUNE_REV}"
                )
    return {"root": str(rune_root), "git_rev": git_rev, "tree_sha256": actual}


def find_rune_root(explicit: Path | None) -> Path:
    candidates: list[Path] = []
    if explicit is not None:
        candidates.append(explicit)
    vendor = os.environ.get("AUXOS_VENDOR_DIR")
    if vendor:
        base = Path(vendor)
        candidates.extend(
            [
                base,
                base / "rune",
                base / "rune" / PINNED_RUNE_REV,
                base / "rune" / "4c14c01",
                base / f"rune-{PINNED_RUNE_REV}",
            ]
        )
    cargo_home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    checkouts = cargo_home / "git" / "checkouts"
    if checkouts.is_dir():
        for repo_dir in sorted(checkouts.glob("rune-*")):
            direct = repo_dir / "4c14c01"
            if direct.is_dir():
                candidates.append(direct)
            for child in sorted(repo_dir.iterdir()):
                if child.is_dir() and child.name != "4c14c01":
                    candidates.append(child)
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    raise SystemExit(
        "Pinned Rune source not found. Set AUXOS_VENDOR_DIR to a Rune rev "
        f"{PINNED_RUNE_REV} checkout/archive or populate the offline cargo git cache."
    )


def find_bytemuck_root(explicit: Path | None) -> Path:
    candidates: list[Path] = []
    if explicit is not None:
        candidates.append(explicit)
    vendor = os.environ.get("AUXOS_VENDOR_DIR")
    if vendor:
        base = Path(vendor)
        candidates.extend([base / f"bytemuck-{PINNED_BYTEMUCK_VERSION}", base / "bytemuck"])
    cargo_home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    registry = cargo_home / "registry" / "src"
    if registry.is_dir():
        for index in sorted(registry.iterdir()):
            candidates.append(index / f"bytemuck-{PINNED_BYTEMUCK_VERSION}")
    for candidate in candidates:
        manifest = candidate / "Cargo.toml"
        if manifest.is_file() and f'version = "{PINNED_BYTEMUCK_VERSION}"' in manifest.read_text(
            encoding="utf-8"
        ):
            actual = tree_hash(candidate)
            if actual != PINNED_BYTEMUCK_TREE_SHA256:
                raise SystemExit(
                    f"bytemuck tree mismatch: expected {PINNED_BYTEMUCK_TREE_SHA256}, got {actual}"
                )
            return candidate
    raise SystemExit(
        f"Pinned bytemuck {PINNED_BYTEMUCK_VERSION} not found offline; set AUXOS_VENDOR_DIR."
    )


def stage_workspace(
    rune_root: Path,
    bytemuck_root: Path,
    work_dir: Path,
    include_surface: bool = False,
    bin_name: str = "auxos-port-runtime",
) -> Path:
    global RUNE, AUX
    RUNE = rune_root
    stage = work_dir
    if stage.exists():
        shutil.rmtree(stage)
    AUX = stage / "auxos"
    AUX.mkdir(parents=True)

    for item in ("src", "std-shim", "procwatch", "vendor"):
        src = REPO / "runtime" / "auxos" / item
        if src.exists():
            shutil.copytree(
                src,
                AUX / item,
                ignore=shutil.ignore_patterns("target", "__pycache__"),
            )
    if include_surface:
        shutil.copytree(
            REPO / "ui" / "platform",
            AUX / "surface-platform",
            ignore=shutil.ignore_patterns("target", "__pycache__", "tests"),
        )

    deps = AUX / "deps/crates"
    deps.mkdir(parents=True)
    known: dict[str, str] = {}
    for crate in SELECTED:
        src = RUNE / "crates" / crate
        dst = deps / crate
        copy_clean(src, dst)
        known[crate] = f"deps/crates/{crate}"
    copy_clean(bytemuck_root, deps / "bytemuck")
    known["bytemuck"] = "deps/crates/bytemuck"

    dummy_dir = AUX / "deps/dummies"
    workspace_refs: set[str] = set()
    rune_ws = (
        tomllib.loads((RUNE / "Cargo.toml").read_text(encoding="utf-8"))
        .get("workspace", {})
        .get("dependencies", {})
    )
    known["procwatch"] = "procwatch"
    known["rune-libm"] = "vendor/rune-libm"
    for crate in SELECTED:
        patch_manifest(deps / crate / "Cargo.toml", crate, known, dummy_dir, workspace_refs)
        patch_sources(deps / crate)
        patch_extra(deps / crate)
    user_deps = {
        "std": {"package": "auxos-user-std", "path": "std-shim"},
        "rune-cpu-boot": {"path": "deps/crates/rune-cpu-boot"},
        "rune-core": {"path": "deps/crates/rune-core", "default-features": False},
        "rune-paint": {"path": "deps/crates/rune-paint"},
        "rune-text": {
            "path": "deps/crates/rune-text",
            "default-features": False,
            "features": ["text-full", "embedded-sans"],
        },
        "rune-image": {
            "path": "deps/crates/rune-image",
            "default-features": False,
            "features": ["runtime"],
        },
        "rune-json": {"path": "deps/crates/rune-json"},
        "rune-sha": {"path": "deps/crates/rune-sha"},
    }
    if include_surface:
        user_deps["auxos-surface-platform"] = {"path": "surface-platform"}
    ws_deps: dict[str, dict] = {}
    for name, rel in known.items():
        spec: dict = {"path": rel}
        if name == "bytemuck":
            spec["features"] = ["min_const_generics"]
        if name in (
            "rune-core",
            "rune-deflate",
            "rune-image",
            "rune-svg",
            "rune-text",
            "rune-text-fonts",
            "rune-text-raster",
            "rune-vector",
        ):
            spec["default-features"] = False
        ws_deps[name] = spec
    for name in sorted(workspace_refs):
        if name in ws_deps:
            continue
        orig = rune_ws.get(name)
        version = "0.0.1"
        if isinstance(orig, dict):
            version = str(orig.get("version", "0.0.1"))
        elif isinstance(orig, str):
            version = orig
        dpath = create_dummy(dummy_dir, name, version)
        ws_deps[name] = {"path": dpath}

    for name, feats in DUMMY_FEATURES.items():
        safe = re.sub(r"[^A-Za-z0-9_-]", "_", name)
        d = dummy_dir / safe
        if d.is_dir():
            mt = d / "Cargo.toml"
            text = mt.read_text(encoding="utf-8")
            if feats and "[features]" not in text:
                text += "\n[features]\n" + "".join(
                    f'{re.sub(r"[^A-Za-z0-9_-]", "_", f)} = []\n' for f in sorted(feats)
                )
            mt.write_text(text, encoding="utf-8")


    members = [".", "std-shim", "procwatch", "vendor/rune-libm"]
    if include_surface:
        members.append("surface-platform")
    for crate in SELECTED:
        if crate == "rune-libm":
            continue
        members.append(f"deps/crates/{crate}")
    members.append("deps/crates/bytemuck")
    if dummy_dir.exists():
        for d in sorted(p for p in dummy_dir.iterdir() if p.is_dir()):
            members.append(f"deps/dummies/{d.name}")
    root = {
        "package": {
            "name": "auxos-port-runtime",
            "version": "0.1.0",
            "edition": "2024",
            "publish": False,
        },
        "lints": {"workspace": True},
        "dependencies": user_deps,
        "workspace": {
            "resolver": "2",
            "members": members,
            "package": {
                "version": "0.0.1",
                "edition": "2024",
                "license": "MIT",
                "publish": False,
            },
            "lints": {
                "rust": {
                    "unsafe_op_in_unsafe_fn": "deny",
                    "unused_must_use": "deny",
                }
            },
            "dependencies": ws_deps,
        },
        "profile": {
            "release": {
                "opt-level": 2,
                "lto": "thin",
                "codegen-units": 1,
                "panic": "abort",
                "debug": 0,
            }
        },
    }
    if include_surface:
        root["bin"] = [
            {
                "name": "auxos-surface-inspector",
                "path": "src/surface_inspector.rs",
            }
        ]
    elif bin_name == "auxos-vm-desktop":
        root["bin"] = [
            {
                "name": "auxos-vm-desktop",
                "path": "src/vm_desktop.rs",
            }
        ]
    (AUX / "Cargo.toml").write_text(toml_dump(root), encoding="utf-8")
    return AUX


def build_user_elf(
    stage_root: Path,
    target_dir: Path,
    output: Path,
    rune_root: Path,
    bytemuck_root: Path,
    bin_name: str = "auxos-port-runtime",
) -> dict:
    target_json_dir = REPO / "runtime" / "auxos"
    linker_script = target_json_dir / "user.ld"
    env = os.environ.copy()
    env["RUST_TARGET_PATH"] = str(target_json_dir)
    env["RUSTFLAGS"] = (
        "-Zunstable-options "
        f"-Clink-arg=-T{linker_script} "
        "-Clink-arg=--build-id=none"
    )
    cmd = [
        "cargo",
        "+nightly",
        "build",
        "--release",
        "-Z",
        "build-std=core,alloc",
        "-Z",
        "build-std-features=compiler-builtins-mem",
        "--target",
        "x86_64-auxos-user",
        "--offline",
        "--bin",
        bin_name,
        "--target-dir",
        str(target_dir),
    ]
    result = subprocess.run(cmd, cwd=stage_root, env=env, capture_output=True, text=True)
    if result.returncode != 0:
        sys.stderr.write(result.stdout)
        sys.stderr.write(result.stderr)
        raise SystemExit(f"PORT runtime build failed with exit {result.returncode}")
    elf = target_dir / "x86_64-auxos-user/release" / bin_name
    if not elf.is_file():
        raise SystemExit(f"runtime ELF missing after build: {elf}")
    output.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(elf, output)
    return {
        "output": str(output),
        "output_sha256": file_sha256(output),
        "rune_revision": PINNED_RUNE_REV,
        "rune_root": str(rune_root),
        "bytemuck_version": PINNED_BYTEMUCK_VERSION,
        "bin": bin_name,
        "stage_root": str(stage_root),
    }


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="Destination PORT user ELF path")
    parser.add_argument(
        "--work-dir",
        type=Path,
        default=None,
        help="Isolated staging/work directory (default: temporary directory)",
    )
    parser.add_argument(
        "--target-dir",
        type=Path,
        default=None,
        help="Cargo target directory for staged builds (default: <work-dir>/target)",
    )
    parser.add_argument("--rune-source", type=Path, default=None, help="Pinned Rune checkout override")
    parser.add_argument("--bytemuck-source", type=Path, default=None, help="Pinned bytemuck source override")
    parser.add_argument("--report", type=Path, default=None, help="Optional JSON provenance/build report")
    parser.add_argument(
        "--bin",
        choices=("auxos-port-runtime", "auxos-surface-inspector", "auxos-vm-desktop"),
        default="auxos-port-runtime",
        help="Userspace binary to build (surface inspector includes ui/platform; vm desktop is the preview UI)",
    )
    args = parser.parse_args()

    rune_root = find_rune_root(args.rune_source)
    provenance = validate_rune_root(rune_root)
    bytemuck_root = find_bytemuck_root(args.bytemuck_source)

    temp_ctx = None
    if args.work_dir is None:
        temp_ctx = tempfile.TemporaryDirectory(prefix="auxos-port-stage-")
        work_dir = Path(temp_ctx.name)
    else:
        work_dir = args.work_dir.resolve()
        work_dir.mkdir(parents=True, exist_ok=True)
    target_dir = args.target_dir.resolve() if args.target_dir is not None else work_dir / "target"
    include_surface = args.bin == "auxos-surface-inspector"
    stage_root = stage_workspace(
        rune_root,
        bytemuck_root,
        work_dir,
        include_surface=include_surface,
        bin_name=args.bin,
    )
    info = build_user_elf(
        stage_root,
        target_dir,
        args.output.resolve(),
        rune_root,
        bytemuck_root,
        bin_name=args.bin,
    )
    info["rune_tree_sha256"] = provenance["tree_sha256"]
    info["rune_git_rev"] = provenance["git_rev"]
    info["bytemuck_tree_sha256"] = PINNED_BYTEMUCK_TREE_SHA256
    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(info, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        f"runtime ELF ({info['bin']}): {info['output']} sha256={info['output_sha256']} "
        f"rune_rev={PINNED_RUNE_REV}"
    )
    if temp_ctx is not None:
        temp_ctx.cleanup()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
