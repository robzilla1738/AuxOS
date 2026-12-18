#!/usr/bin/env python3
"""Emit deterministic WebAssembly fixture binaries for runtime/components tests."""

from __future__ import annotations

import argparse
from pathlib import Path

MODULE = "auxos:action/worker@1.0.0"
I32 = 0x7F


def uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def sleb(value: int) -> bytes:
    out = bytearray()
    more = True
    while more:
        byte = value & 0x7F
        value >>= 7
        if (value == 0 and not (byte & 0x40)) or (value == -1 and (byte & 0x40)):
            more = False
        else:
            byte |= 0x80
        out.append(byte)
    return bytes(out)


def string(text: str) -> bytes:
    encoded = text.encode("utf-8")
    return uleb(len(encoded)) + encoded


def section(section_id: int, payload: bytes) -> bytes:
    return bytes([section_id]) + uleb(len(payload)) + payload


def vector(items: list[bytes]) -> bytes:
    return uleb(len(items)) + b"".join(items)


def build_module(body_instructions: bytes, extra_locals: int = 1) -> bytes:
    # Types: 0=(i32)->i32, 1=(i32,i32)->i32
    type0 = bytes([0x60]) + uleb(1) + bytes([I32]) + uleb(1) + bytes([I32])
    type1 = bytes([0x60]) + uleb(2) + bytes([I32, I32]) + uleb(1) + bytes([I32])
    type_section = section(1, vector([type0, type1]))
    imports = [
        string(MODULE) + string("grant-read") + bytes([0x00]) + uleb(0),
        string(MODULE) + string("record-effect") + bytes([0x00]) + uleb(1),
        string(MODULE) + string("charge-budget") + bytes([0x00]) + uleb(0),
        string(MODULE) + string("release-handle") + bytes([0x00]) + uleb(0),
    ]
    import_section = section(2, vector(imports))
    function_section = section(3, vector([uleb(0)]))
    export_section = section(7, vector([string("run") + bytes([0x00]) + uleb(4)]))
    local_decl = uleb(1) + uleb(extra_locals) + bytes([I32]) if extra_locals else uleb(0)
    body = local_decl + body_instructions + bytes([0x0B])
    code_section = section(10, vector([uleb(len(body)) + body]))
    return b"\0asm\x01\x00\x00\x00" + type_section + import_section + function_section + export_section + code_section


def action_body() -> bytes:
    # run(seed): handle=grant_read(seed+1); charge_budget(10); record_effect(7, seed*3);
    # release_handle(handle); return seed+1.
    return b"".join(
        [
            bytes([0x20, 0x00]),
            bytes([0x41]) + sleb(1),
            bytes([0x6A]),
            bytes([0x10, 0x00]),
            bytes([0x21, 0x01]),
            bytes([0x41]) + sleb(10),
            bytes([0x10, 0x02]),
            bytes([0x1A]),
            bytes([0x41]) + sleb(7),
            bytes([0x20, 0x00]),
            bytes([0x41]) + sleb(3),
            bytes([0x6C]),
            bytes([0x10, 0x01]),
            bytes([0x1A]),
            bytes([0x20, 0x01]),
            bytes([0x10, 0x03]),
            bytes([0x1A]),
            bytes([0x20, 0x00]),
            bytes([0x41]) + sleb(1),
            bytes([0x6A]),
        ]
    )


def trap_body() -> bytes:
    prefix = action_body()[: action_body().index(bytes([0x41]) + sleb(7))]
    return prefix + bytes([0x00])


def spin_body() -> bytes:
    # locals: local0 seed, local1 counter. counter=seed; loop { counter-=1; br_if 0 (counter!=0) }; return counter
    return b"".join(
        [
            bytes([0x20, 0x00]),
            bytes([0x21, 0x01]),
            bytes([0x03, 0x40]),
            bytes([0x20, 0x01]),
            bytes([0x41, 0x01]),
            bytes([0x6B]),
            bytes([0x22, 0x01]),
            bytes([0x0D, 0x00]),
            bytes([0x0B]),
            bytes([0x20, 0x01]),
        ]
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Build deterministic WASM fixtures.")
    parser.add_argument("--out", type=Path, default=Path(__file__).resolve().parent.parent / "fixtures")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    fixtures = {
        "notes_action.wasm": build_module(action_body()),
        "trap.wasm": build_module(trap_body()),
        "spin.wasm": build_module(spin_body()),
    }
    for name, payload in fixtures.items():
        (args.out / name).write_bytes(payload)
        print(f"{name} bytes={len(payload)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
