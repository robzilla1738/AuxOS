#!/usr/bin/env python3
"""Deterministic SVG style-guide generator for the AuxOS theme.

Usage:
    python3 tools/render_preview.py            # write fixtures/style_guide.svg
    python3 tools/render_preview.py --check    # verify the checked-in SVG matches

The generator reads fixtures/tokens.json (the manifest locked to the Rust crate by
tests/token_manifest.rs), re-verifies WCAG contrast ratios and spring settle times,
and emits one deterministic SVG with no timestamps or external assets.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parent.parent
TOKENS_PATH = ROOT / "fixtures" / "tokens.json"
SVG_PATH = ROOT / "fixtures" / "style_guide.svg"

WIDTH = 1800
HEIGHT = 2140

HERO = (64, 148, 1672, 760)
MAIN_WINDOW = (96, 226, 980, 654)
PALETTE_WINDOW = (1104, 246, 600, 410)
TERMINAL_WINDOW = (1104, 680, 600, 198)
TYPOGRAPHY_CARD = (64, 940, 540, 352)
SHAPE_CARD = (628, 940, 540, 352)
MOTION_CARD = (1192, 940, 544, 352)
DARK_PALETTE_CARD = (64, 1328, 820, 716)
LIGHT_CARD = (908, 1328, 404, 340)
HC_CARD = (1332, 1328, 404, 340)
CONTRAST_CARD = (908, 1692, 828, 352)
LIGHT_WINDOW = (928, 1414, 364, 152)
HC_WINDOW = (1352, 1414, 364, 152)

PREVIEW_TOKENS = [
    "canvas",
    "surface",
    "surface_raised",
    "surface_sunken",
    "surface_overlay",
    "border",
    "border_strong",
    "text_primary",
    "text_secondary",
    "text_muted",
    "accent",
    "accent_hover",
    "accent_subtle",
    "on_accent",
    "highlight",
    "highlight_subtle",
    "success",
    "warning",
    "danger",
    "info",
    "focus_ring",
    "protected_background",
    "protected_foreground",
    "protected_border",
]

Q30 = 1 << 30
LUMINANCE_OFFSET_Q30 = 53_687_091


def fmt(value: float) -> str:
    rounded = round(float(value), 2)
    if rounded == int(rounded):
        return str(int(rounded))
    return f"{rounded:.2f}".rstrip("0").rstrip(".")


def esc(value: object) -> str:
    return escape(str(value))


def parse_color(value: str) -> tuple[int, int, int, int]:
    digits = value.removeprefix("#")
    if len(digits) not in (6, 8):
        raise ValueError(f"invalid color {value!r}")
    channels = [int(digits[index : index + 2], 16) for index in range(0, len(digits), 2)]
    if len(channels) == 3:
        channels.append(255)
    return channels[0], channels[1], channels[2], channels[3]


def rgb6(value: str) -> str:
    return "#" + value.removeprefix("#")[:6].upper()


def hex6(r: int, g: int, b: int) -> str:
    return f"#{r:02X}{g:02X}{b:02X}"


def linear_channel_q30(channel: int) -> int:
    if channel <= 10:
        return ((channel << 30) * 5) // 16_473
    numerator = (channel * 1_000_000 + 14_025_000) << 30
    t_q30 = numerator // 269_025_000
    t_squared_q30 = (t_q30 * t_q30) >> 30
    root_q30 = fifth_root_q30(t_squared_q30)
    return (t_squared_q30 * root_q30) >> 30


def pow_q30(base_q30: int, exponent: int) -> int:
    result = Q30
    for _ in range(exponent):
        result = (result * base_q30) >> 30
    return result


def fifth_root_q30(value_q30: int) -> int:
    low = 0
    high = Q30
    while low < high:
        mid = (low + high + 1) // 2
        if pow_q30(mid, 5) <= value_q30:
            low = mid
        else:
            high = mid - 1
    return low


def contrast_ratio_x100(first: str, second: str) -> int:
    r1, g1, b1, _ = parse_color(first)
    r2, g2, b2, _ = parse_color(second)
    lum1 = (2126 * linear_channel_q30(r1) + 7152 * linear_channel_q30(g1) + 722 * linear_channel_q30(b1)) // 10_000
    lum2 = (2126 * linear_channel_q30(r2) + 7152 * linear_channel_q30(g2) + 722 * linear_channel_q30(b2)) // 10_000
    lighter, darker = max(lum1, lum2), min(lum1, lum2)
    return ((lighter + LUMINANCE_OFFSET_Q30) * 100 + (darker + LUMINANCE_OFFSET_Q30) // 2) // (
        darker + LUMINANCE_OFFSET_Q30
    )


def format_ratio(ratio_x100: int) -> str:
    return f"{ratio_x100 // 100}.{ratio_x100 % 100:02d}:1"


def require_contrast(foreground: str, background: str, minimum: int, label: str) -> int:
    ratio = contrast_ratio_x100(foreground, background)
    if ratio < minimum:
        raise ValueError(f"{label}: contrast {ratio} < {minimum}")
    return ratio


def verify_palette(name: str, palette: dict[str, str]) -> int:
    high = name == "high_contrast"
    body_min = 1500 if high else 450
    primary_min = 1500 if high else 700
    support_min = 700 if high else 450
    ui_min = 700 if high else 300
    checks: list[int] = []

    def check(key: str, background_key: str, minimum: int) -> None:
        ratio = require_contrast(
            palette[key], palette[background_key], minimum, f"{name} {key}/{background_key}"
        )
        checks.append(ratio)

    main_surfaces = [
        "canvas",
        "surface",
        "surface_raised",
        "surface_overlay",
        "surface_sunken",
        "editor_background",
    ]
    for surface in main_surfaces:
        check("text_primary", surface, primary_min)
        check("text_secondary", surface, body_min)
        check("text_muted", surface, body_min)
    for surface in ["surface_hover", "surface_active", "surface_selected"]:
        check("text_primary", surface, primary_min)
    check("text_primary", "selection", primary_min)
    for fill in ["accent", "accent_hover", "accent_pressed"]:
        check("on_accent", fill, 700 if high else 450)
    for surface in ["canvas", "surface", "surface_raised"]:
        check("accent", surface, body_min)
    check("accent", "accent_subtle", support_min)
    check("text_primary", "accent_subtle", body_min)
    check("on_teal", "teal", support_min)
    check("teal", "teal_subtle", support_min)
    check("teal", "surface", support_min)
    check("on_highlight", "highlight", support_min)
    check("text_primary", "highlight_subtle", body_min)
    check("warning", "highlight_subtle", support_min)
    for status in ["success", "warning", "danger", "info"]:
        check(status, "surface", support_min)
        check(status, "canvas", support_min)
        check(status, f"{status}_subtle", support_min)
        check("text_primary", f"{status}_subtle", body_min)
    for syntax in [
        "syntax_keyword",
        "syntax_string",
        "syntax_number",
        "syntax_comment",
        "syntax_function",
    ]:
        check(syntax, "editor_background", support_min)
    check("editor_foreground", "editor_background", primary_min)
    check("terminal_foreground", "terminal_background", primary_min)
    for surface in ["canvas", "surface", "surface_raised", "surface_overlay", "surface_sunken"]:
        check("focus_ring", surface, ui_min)
        check("border_strong", surface, ui_min)
    check("protected_foreground", "protected_background", primary_min)
    check("protected_border", "protected_background", ui_min)
    return len(checks)


def trunc_div(numerator: int, denominator: int) -> int:
    if numerator >= 0:
        return numerator // denominator
    return -((-numerator) // denominator)


def spring_settle_ms(stiffness: int, damping: int, mass: int) -> int:
    step_q16 = (1 << 16) // 120
    one_q16 = 1 << 16
    position_epsilon_q16 = 66
    velocity_epsilon_q16 = 655
    max_position_q16 = 4 * one_q16
    max_velocity_q16 = 40 * one_q16
    max_steps = 1200
    position = 0
    velocity = 0
    settled_steps = 0
    for step in range(1, max_steps + 1):
        displacement = one_q16 - position
        force = stiffness * displacement - damping * velocity
        acceleration = trunc_div(force, mass)
        velocity = max(-max_velocity_q16, min(max_velocity_q16, velocity + ((acceleration * step_q16) >> 16)))
        position = max(-max_position_q16, min(max_position_q16, position + ((velocity * step_q16) >> 16)))
        if abs(position - one_q16) <= position_epsilon_q16 and abs(velocity) <= velocity_epsilon_q16:
            settled_steps += 1
            if settled_steps >= 2:
                return (step * 1000 + 119) // 120
        else:
            settled_steps = 0
    return (max_steps * 1000 + 119) // 120


def validate_tokens(tokens: dict) -> int:
    if tokens.get("schema") != 1:
        raise ValueError("unsupported token manifest schema")
    palettes = tokens["palettes"]
    if sorted(palettes) != ["dark", "high_contrast", "light"]:
        raise ValueError("manifest must define dark, light, and high_contrast palettes")
    palette_sizes = {len(palette) for palette in palettes.values()}
    if palette_sizes != {49}:
        raise ValueError("every palette must define 49 tokens")
    contrast_checks = sum(verify_palette(name, palette) for name, palette in palettes.items())
    if contrast_checks != 213:
        raise ValueError(f"expected 213 contrast checks, got {contrast_checks}")

    spacing = tokens["spacing"]
    values = list(spacing.values())
    if values[0] != 0 or any(a >= b for a, b in zip(values, values[1:])):
        raise ValueError("spacing scale must be strictly increasing from zero")
    for radius in ["xs", "sm", "md", "lg", "xl"]:
        if tokens["radius"][radius] <= tokens["radius"]["none"]:
            raise ValueError(f"radius {radius} must be positive")
    if tokens["radius"]["full"] <= tokens["radius"]["xl"]:
        raise ValueError("radius full must exceed xl")
    widths = list(tokens["border_width"].values())
    if any(a >= b for a, b in zip(widths, widths[1:])):
        raise ValueError("border widths must be strictly increasing")
    if any(value <= 0 for value in tokens["metrics"].values()):
        raise ValueError("metrics must be positive")

    families = tokens["typography"]["families"]
    for name, role in tokens["typography"]["roles"].items():
        if role["family"] not in families:
            raise ValueError(f"typography role {name} has unknown family")
        if role["line_height"] < role["size"]:
            raise ValueError(f"typography role {name} line height below size")
        if not 400 <= role["weight"] <= 700 or role["weight"] % 100:
            raise ValueError(f"typography role {name} has invalid weight")

    geometry = tokens["elevation"]["geometry"]
    levels = ["flat", "low", "medium", "high", "overlay"]
    if set(geometry) != set(levels):
        raise ValueError("elevation geometry must define flat through overlay")
    for level in levels[1:]:
        if geometry[level]["blur"] <= 0 or geometry[level]["y"] <= 0:
            raise ValueError(f"elevation {level} must carry a positive shadow")
    for lower, higher in zip(levels[1:], levels[2:]):
        if geometry[higher]["y"] < geometry[lower]["y"] or geometry[higher]["blur"] < geometry[lower]["blur"]:
            raise ValueError(f"elevation {higher} must not decrease")
    for appearance, alphas in tokens["elevation"]["alpha"].items():
        if sorted(alphas) != sorted(geometry):
            raise ValueError(f"elevation alpha table for {appearance} has wrong levels")
        if list(alphas.values()) != sorted(alphas.values()):
            raise ValueError(f"elevation alpha for {appearance} must increase")

    motion = tokens["motion"]
    durations = list(motion["durations"].values())
    if durations[0] != 0 or any(a >= b for a, b in zip(durations, durations[1:])):
        raise ValueError("durations must be strictly increasing from zero")
    for name, points in motion["easings"].items():
        if len(points) != 4 or any(not 0 <= value <= 1000 for value in points):
            raise ValueError(f"easing {name} has invalid control points")
    for name, spring in motion["springs"].items():
        computed = spring_settle_ms(spring["stiffness"], spring["damping"], spring["mass"])
        if computed != spring["settle_ms"]:
            raise ValueError(f"spring {name} settle_ms {spring['settle_ms']} != computed {computed}")
    spring_order = [motion["springs"][name]["settle_ms"] for name in ["snappy", "calm", "gentle"]]
    if spring_order != sorted(spring_order) or len(set(spring_order)) != 3:
        raise ValueError("spring presets must settle in snappy < calm < gentle order")
    for name, role in motion["roles"].items():
        if role["duration"] not in motion["durations"]:
            raise ValueError(f"motion role {name} has unknown duration")
        if role["easing"] not in motion["easings"]:
            raise ValueError(f"motion role {name} has unknown easing")
        if role["spring"] is not None and role["spring"] not in motion["springs"]:
            raise ValueError(f"motion role {name} has unknown spring")
    return contrast_checks


def load_tokens() -> tuple[dict, int]:
    with TOKENS_PATH.open(encoding="utf-8") as handle:
        tokens = json.load(handle)
    return tokens, validate_tokens(tokens)


def svg_rect(
    x: float,
    y: float,
    width: float,
    height: float,
    fill: str,
    rx: float = 0,
    stroke: str | None = None,
    stroke_width: float | None = None,
    opacity: float | None = None,
    extra: str = "",
) -> str:
    parts = [
        f'x="{fmt(x)}"',
        f'y="{fmt(y)}"',
        f'width="{fmt(width)}"',
        f'height="{fmt(height)}"',
        f'fill="{fill}"',
    ]
    if rx:
        parts.append(f'rx="{fmt(rx)}"')
    if stroke is not None:
        parts.append(f'stroke="{stroke}"')
        parts.append(f'stroke-width="{fmt(stroke_width if stroke_width is not None else 1)}"')
    if opacity is not None:
        parts.append(f'opacity="{fmt(opacity)}"')
    if extra:
        parts.append(extra)
    return f'<rect {" ".join(parts)}/>'


def svg_circle(
    cx: float,
    cy: float,
    r: float,
    fill: str = "none",
    stroke: str | None = None,
    stroke_width: float | None = None,
    opacity: float | None = None,
) -> str:
    parts = [f'cx="{fmt(cx)}"', f'cy="{fmt(cy)}"', f'r="{fmt(r)}"', f'fill="{fill}"']
    if stroke is not None:
        parts.append(f'stroke="{stroke}"')
        parts.append(f'stroke-width="{fmt(stroke_width if stroke_width is not None else 1)}"')
    if opacity is not None:
        parts.append(f'opacity="{fmt(opacity)}"')
    return f'<circle {" ".join(parts)}/>'


def svg_line(
    x1: float,
    y1: float,
    x2: float,
    y2: float,
    stroke: str,
    width: float = 1,
    opacity: float | None = None,
    dash: str | None = None,
) -> str:
    parts = [
        f'x1="{fmt(x1)}"',
        f'y1="{fmt(y1)}"',
        f'x2="{fmt(x2)}"',
        f'y2="{fmt(y2)}"',
        f'stroke="{stroke}"',
        f'stroke-width="{fmt(width)}"',
        'stroke-linecap="round"',
    ]
    if opacity is not None:
        parts.append(f'opacity="{fmt(opacity)}"')
    if dash is not None:
        parts.append(f'stroke-dasharray="{dash}"')
    return f'<line {" ".join(parts)}/>'


def svg_path(
    d: str,
    fill: str = "none",
    stroke: str | None = None,
    stroke_width: float | None = None,
    opacity: float | None = None,
    extra: str = "",
) -> str:
    parts = [f'd="{d}"', f'fill="{fill}"']
    if stroke is not None:
        parts.append(f'stroke="{stroke}"')
        parts.append(f'stroke-width="{fmt(stroke_width if stroke_width is not None else 1)}"')
        parts.append('stroke-linecap="round"')
        parts.append('stroke-linejoin="round"')
    if opacity is not None:
        parts.append(f'opacity="{fmt(opacity)}"')
    if extra:
        parts.append(extra)
    return f'<path {" ".join(parts)}/>'


def svg_text(
    x: float,
    y: float,
    content: str,
    role: str,
    fill: str,
    anchor: str | None = None,
    opacity: float | None = None,
    extra: str = "",
) -> str:
    parts = [
        f'x="{fmt(x)}"',
        f'y="{fmt(y)}"',
        f'class="{role}"',
        f'fill="{fill}"',
    ]
    if anchor is not None:
        parts.append(f'text-anchor="{anchor}"')
    if opacity is not None:
        parts.append(f'opacity="{fmt(opacity)}"')
    if extra:
        parts.append(extra)
    return f'<text {" ".join(parts)}>{esc(content)}</text>'


def svg_rich_text(
    x: float,
    y: float,
    segments: list[tuple[str, str]],
    role: str,
    fill: str,
    anchor: str | None = None,
) -> str:
    spans = "".join(f'<tspan fill="{color}">{esc(text)}</tspan>' for text, color in segments)
    attrs = [f'x="{fmt(x)}"', f'y="{fmt(y)}"', f'class="{role}"', f'fill="{fill}"', 'xml:space="preserve"']
    if anchor is not None:
        attrs.append(f'text-anchor="{anchor}"')
    return f'<text {" ".join(attrs)}>{spans}</text>'


def brand_mark(tokens: dict, x: float, y: float, size: float) -> str:
    dark = tokens["palettes"]["dark"]
    scale = size / 48
    glyph = dark["on_accent"]
    return (
        f'<g transform="translate({fmt(x)} {fmt(y)}) scale({fmt(scale)})">'
        + svg_rect(0, 0, 48, 48, "url(#brand-gradient)", rx=14)
        + svg_path("M15 36 L24 12 L33 36", stroke=glyph, stroke_width=4.5)
        + svg_path("M19 28 L29 28", stroke=glyph, stroke_width=4.5)
        + "</g>"
    )


def build_css(tokens: dict) -> str:
    lines = ["<style>"]
    families = tokens["typography"]["families"]
    for name, role in tokens["typography"]["roles"].items():
        tracking = role["tracking"] * role["size"] / 1000
        declarations = [
            f"font-family: {families[role['family']]};",
            f"font-size: {fmt(role['size'])}px;",
            f"font-weight: {role['weight']};",
        ]
        if tracking:
            declarations.append(f"letter-spacing: {fmt(tracking)}px;")
        lines.append(f"  .{name} {{ {' '.join(declarations)} }}")
    lines.append("  text { font-kerning: normal; }")
    lines.append("</style>")
    return "\n".join(lines)


def build_defs(tokens: dict) -> str:
    dark = tokens["palettes"]["dark"]
    light = tokens["palettes"]["light"]
    elevation = tokens["elevation"]
    parts = ["<defs>", build_css(tokens)]

    parts.append(
        '<linearGradient id="poster-bg" x1="0" y1="0" x2="1" y2="1">'
        f'<stop offset="0" stop-color="{dark["canvas"]}"/>'
        f'<stop offset="0.55" stop-color="{dark["surface"]}"/>'
        f'<stop offset="1" stop-color="{dark["canvas"]}"/>'
        "</linearGradient>"
    )
    parts.append(
        f'<linearGradient id="brand-gradient" x1="0" y1="0" x2="1" y2="1">'
        f'<stop offset="0" stop-color="{dark["accent"]}"/>'
        f'<stop offset="1" stop-color="{dark["teal"]}"/>'
        "</linearGradient>"
    )
    parts.append(
        f'<radialGradient id="glow-indigo" cx="50%" cy="50%" r="50%">'
        f'<stop offset="0" stop-color="{dark["accent"]}" stop-opacity="0.28"/>'
        f'<stop offset="1" stop-color="{dark["accent"]}" stop-opacity="0"/>'
        "</radialGradient>"
    )
    parts.append(
        f'<radialGradient id="glow-teal" cx="50%" cy="50%" r="50%">'
        f'<stop offset="0" stop-color="{dark["teal"]}" stop-opacity="0.22"/>'
        f'<stop offset="1" stop-color="{dark["teal"]}" stop-opacity="0"/>'
        "</radialGradient>"
    )
    parts.append(
        f'<radialGradient id="glow-amber" cx="50%" cy="50%" r="50%">'
        f'<stop offset="0" stop-color="{dark["highlight"]}" stop-opacity="0.14"/>'
        f'<stop offset="1" stop-color="{dark["highlight"]}" stop-opacity="0"/>'
        "</radialGradient>"
    )
    parts.append(
        '<pattern id="dots" width="32" height="32" patternUnits="userSpaceOnUse">'
        f'<circle cx="2" cy="2" r="1.2" fill="{dark["text_muted"]}" opacity="0.10"/>'
        "</pattern>"
    )
    for appearance, prefix in [("dark", "dark"), ("light", "light")]:
        alphas = elevation["alpha"][appearance]
        for level in ["low", "medium", "high", "overlay"]:
            geometry = elevation["geometry"][level]
            alpha = alphas[level]
            if alpha <= 0:
                continue
            parts.append(
                f'<filter id="shadow-{prefix}-{level}" x="-35%" y="-35%" width="170%" height="190%" '
                'color-interpolation-filters="sRGB">'
                f'<feDropShadow dx="0" dy="{fmt(geometry["y"])}" stdDeviation="{fmt(geometry["blur"] * 0.5)}" '
                f'flood-color="#000000" flood-opacity="{fmt(alpha / 255)}"/>'
                "</filter>"
            )
    for clip_id, rect in [
        ("clip-hero", HERO),
        ("clip-window", MAIN_WINDOW),
        ("clip-palette", PALETTE_WINDOW),
        ("clip-terminal", TERMINAL_WINDOW),
        ("clip-light-window", LIGHT_WINDOW),
        ("clip-hc-window", HC_WINDOW),
    ]:
        x, y, w, h = rect
        radius = 24 if clip_id == "clip-hero" else 16 if clip_id in ("clip-window", "clip-palette") else 12 if clip_id in ("clip-terminal", "clip-light-window", "clip-hc-window") else 0
        parts.append(f'<clipPath id="{clip_id}">{svg_rect(x, y, w, h, "#000000", rx=radius)}</clipPath>')
    parts.append("</defs>")
    return "\n".join(parts)


def badge_parts(
    x: float,
    y: float,
    label: str,
    fill: str,
    text_fill: str,
    height: float = 22,
    role: str = "caption",
    stroke: str | None = None,
    stroke_width: float | None = None,
) -> list[str]:
    size = 12 if role == "caption" else 11
    width = int(len(label) * (size * 0.56) + 20)
    baseline = y + height / 2 + size * 0.34
    parts = [
        svg_rect(x, y, width, height, fill, rx=height / 2, stroke=stroke, stroke_width=stroke_width),
        svg_text(x + width / 2, baseline, label, role, text_fill, anchor="middle"),
    ]
    return parts


def icon(tokens: dict, kind: str, cx: float, cy: float, color: str) -> str:
    if kind == "search":
        return (
            svg_circle(cx - 1.5, cy - 1.5, 4.6, stroke=color, stroke_width=1.6)
            + svg_line(cx + 2, cy + 2, cx + 6, cy + 6, color, 1.6)
        )
    if kind == "home":
        return (
            svg_path(f"M{cx - 7} {cy + 1} L{cx} {cy - 6} L{cx + 7} {cy + 1}", stroke=color, stroke_width=1.6)
            + svg_path(
                f"M{cx - 5} {cy} L{cx - 5} {cy + 6} L{cx + 5} {cy + 6} L{cx + 5} {cy}",
                stroke=color,
                stroke_width=1.6,
            )
        )
    if kind == "inbox":
        return (
            svg_rect(cx - 7, cy - 5, 14, 12, "none", rx=2.5, stroke=color, stroke_width=1.6)
            + svg_path(f"M{cx - 7} {cy + 1} L{cx - 3} {cy + 1} L{cx - 2} {cy + 4} L{cx + 2} {cy + 4} L{cx + 3} {cy + 1} L{cx + 7} {cy + 1}", stroke=color, stroke_width=1.6)
        )
    if kind == "design":
        return (
            svg_path(f"M{cx} {cy - 7} L{cx + 7} {cy} L{cx} {cy + 7} L{cx - 7} {cy} Z", stroke=color, stroke_width=1.6)
            + svg_circle(cx, cy, 2, fill=color)
        )
    if kind == "terminal":
        return (
            svg_path(f"M{cx - 6} {cy - 5} L{cx} {cy} L{cx - 6} {cy + 5}", stroke=color, stroke_width=1.6)
            + svg_line(cx + 1, cy + 5, cx + 7, cy + 5, color, 1.6)
        )
    if kind == "settings":
        return (
            svg_line(cx - 7, cy - 4, cx + 7, cy - 4, color, 1.6)
            + svg_circle(cx - 2, cy - 4, 2, fill=color)
            + svg_line(cx - 7, cy, cx + 7, cy, color, 1.6)
            + svg_circle(cx + 3, cy, 2, fill=color)
            + svg_line(cx - 7, cy + 4, cx + 7, cy + 4, color, 1.6)
            + svg_circle(cx - 3, cy + 4, 2, fill=color)
        )
    if kind == "grid":
        squares = []
        for dx in (-7, 1):
            for dy in (-7, 1):
                squares.append(svg_rect(cx + dx, cy + dy, 6, 6, "none", rx=1.5, stroke=color, stroke_width=1.4))
        return "".join(squares)
    if kind == "sun":
        rays = [
            svg_line(cx - 8, cy, cx - 6, cy, color, 1.5),
            svg_line(cx + 6, cy, cx + 8, cy, color, 1.5),
            svg_line(cx, cy - 8, cx, cy - 6, color, 1.5),
            svg_line(cx, cy + 6, cx, cy + 8, color, 1.5),
            svg_line(cx - 6, cy - 6, cx - 4.5, cy - 4.5, color, 1.5),
            svg_line(cx + 4.5, cy + 4.5, cx + 6, cy + 6, color, 1.5),
            svg_line(cx + 6, cy - 6, cx + 4.5, cy - 4.5, color, 1.5),
            svg_line(cx - 4.5, cy + 4.5, cx - 6, cy + 6, color, 1.5),
        ]
        return svg_circle(cx, cy, 3.6, stroke=color, stroke_width=1.6) + "".join(rays)
    if kind == "focus":
        return "".join(
            svg_path(path, stroke=color, stroke_width=1.6)
            for path in [
                f"M{cx - 7} {cy - 2} L{cx - 7} {cy - 7} L{cx - 2} {cy - 7}",
                f"M{cx + 2} {cy - 7} L{cx + 7} {cy - 7} L{cx + 7} {cy - 2}",
                f"M{cx + 7} {cy + 2} L{cx + 7} {cy + 7} L{cx + 2} {cy + 7}",
                f"M{cx - 2} {cy + 7} L{cx - 7} {cy + 7} L{cx - 7} {cy + 2}",
            ]
        )
    if kind == "sidebar":
        return (
            svg_rect(cx - 7, cy - 6, 14, 12, "none", rx=2.5, stroke=color, stroke_width=1.5)
            + svg_line(cx - 2, cy - 6, cx - 2, cy + 6, color, 1.5)
        )
    if kind == "sparkle":
        return svg_path(
            f"M{cx} {cy - 7} L{cx + 2} {cy - 2} L{cx + 7} {cy} L{cx + 2} {cy + 2} L{cx} {cy + 7} "
            f"L{cx - 2} {cy + 2} L{cx - 7} {cy} L{cx - 2} {cy - 2} Z",
            stroke=color,
            stroke_width=1.5,
        )
    raise ValueError(f"unknown icon {kind}")


def render_header(tokens: dict) -> list[str]:
    dark = tokens["palettes"]["dark"]
    return [
        brand_mark(tokens, 64, 48, 48),
        svg_text(132, 81, "AuxOS", "display", dark["text_primary"]),
        svg_text(133, 103, "Design System · Ink & Lumen", "label", dark["text_secondary"]),
        svg_text(1736, 62, "AUXOS THEME · v0.1", "overline", dark["teal"], anchor="end"),
        svg_text(
            1736,
            86,
            "Deep ink, luminous accents, verified contrast.",
            "body",
            dark["text_secondary"],
            anchor="end",
        ),
        svg_text(
            1736,
            108,
            "3 appearances · 49 color roles · 20 component roles",
            "caption",
            dark["text_muted"],
            anchor="end",
        ),
        svg_line(64, 128, 1736, 128, dark["border_subtle"]),
    ]


def render_desktop_panel(tokens: dict) -> list[str]:
    dark = tokens["palettes"]["dark"]
    x, y, w, h = 84, 166, 1632, 40
    parts = [
        f'<g filter="url(#shadow-dark-low)">',
        svg_rect(x, y, w, h, dark["surface_raised"], rx=12, stroke=dark["border_subtle"]),
        "</g>",
        brand_mark(tokens, 98, 175, 22),
        svg_text(128, 190, "AuxOS", "label", dark["text_primary"]),
        svg_line(186, 177, 186, 195, dark["border_subtle"]),
        svg_text(198, 190, "Ink Workspace", "label", dark["text_secondary"]),
        svg_text(900, 190, "Friday · 18 December", "caption", dark["text_muted"], anchor="middle"),
    ]
    parts.append(svg_rect(1360, 172, 144, 28, dark["surface_sunken"], rx=14, stroke=dark["border_subtle"]))
    parts.append(icon(tokens, "search", 1376, 186, dark["text_muted"]))
    parts.append(svg_text(1390, 190, "Search", "caption", dark["text_muted"]))
    parts.append(svg_rect(1462, 175, 34, 22, dark["surface_hover"], rx=6, stroke=dark["border_subtle"]))
    parts.append(svg_text(1479, 190, "⌘K", "caption", dark["text_secondary"], anchor="middle"))
    parts.append(
        svg_path("M1521 187 Q1530 179 1539 187", stroke=dark["text_muted"], stroke_width=1.6)
        + svg_path("M1525 191 Q1530 186 1535 191", stroke=dark["text_muted"], stroke_width=1.6)
        + svg_circle(1530, 194, 1.5, fill=dark["text_muted"])
    )
    parts.append(svg_rect(1552, 181, 22, 12, "none", rx=3, stroke=dark["text_muted"], stroke_width=1.4))
    parts.append(svg_rect(1555, 184, 12, 6, dark["teal"], rx=1.5))
    parts.append(svg_rect(1576, 185, 2, 4, dark["text_muted"], rx=1))
    parts.append(svg_text(1700, 191, "09:41", "label", dark["text_primary"], anchor="end"))
    return parts


def render_sidebar(tokens: dict) -> list[str]:
    dark = tokens["palettes"]["dark"]
    x, y, w, h = 96, 270, 224, 610
    parts = [
        svg_rect(x, y, w, h, dark["surface_sunken"]),
        svg_line(320, 270, 320, 880, dark["border_subtle"]),
        brand_mark(tokens, 112, 289, 28),
        svg_text(148, 305, "Ink Workspace", "label", dark["text_primary"]),
        svg_text(148, 321, "Personal · 4 notes", "caption", dark["text_muted"]),
        svg_text(112, 356, "WORKSPACE", "overline", dark["text_muted"]),
    ]
    items = [
        (366, "Home", "home", False, None),
        (406, "Inbox", "inbox", False, "3"),
        (446, "Design", "design", True, None),
        (486, "Terminal", "terminal", False, None),
        (526, "Settings", "settings", False, None),
    ]
    for item_y, label, icon_name, selected, count in items:
        if selected:
            parts.append(svg_rect(108, item_y, 200, 36, dark["surface_selected"], rx=6))
            parts.append(svg_rect(110, item_y + 9, 3, 18, dark["accent"], rx=1.5))
        icon_color = dark["accent"] if selected else dark["text_muted"]
        parts.append(icon(tokens, icon_name, 132, item_y + 18, icon_color))
        label_color = dark["text_primary"] if selected else dark["text_secondary"]
        parts.append(svg_text(148, item_y + 23, label, "body", label_color))
        if count is not None:
            parts.append(svg_rect(280, item_y + 9, 22, 18, dark["accent_subtle"], rx=9))
            parts.append(svg_text(291, item_y + 22, count, "caption", dark["accent"], anchor="middle"))
    parts.append(svg_text(112, 588, "PINNED", "overline", dark["text_muted"]))
    parts.append(svg_circle(132, 608, 3.5, fill=dark["teal"]))
    parts.append(svg_text(148, 613, "Design tokens", "body", dark["text_secondary"]))
    parts.append(svg_circle(132, 648, 3.5, fill=dark["highlight"]))
    parts.append(svg_text(148, 653, "Release notes", "body", dark["text_secondary"]))
    parts.append(svg_rect(108, 810, 200, 50, dark["surface"], rx=10, stroke=dark["border_subtle"]))
    parts.append(svg_circle(129, 835, 14, fill=dark["teal_subtle"]))
    parts.append(svg_text(129, 840, "R", "label", dark["teal"], anchor="middle"))
    parts.append(svg_text(151, 833, "Robert", "label", dark["text_primary"]))
    parts.append(svg_text(151, 849, "Workspace admin", "caption", dark["text_muted"]))
    return parts


def render_editor(tokens: dict) -> list[str]:
    dark = tokens["palettes"]["dark"]
    x, y, w, h = 344, 566, 708, 290
    parts = [
        svg_rect(x, y, w, h, dark["editor_background"], rx=8, stroke=dark["border_subtle"]),
        svg_line(x, 600, x + w, 600, dark["border_subtle"]),
        svg_rect(360, 580, 8, 8, dark["accent"], rx=2),
        svg_text(376, 588, "tokens.rs", "code", dark["editor_foreground"]),
        svg_text(1036, 588, "Rust · UTF-8", "caption", dark["syntax_comment"], anchor="end"),
    ]
    colors = {
        "keyword": dark["syntax_keyword"],
        "function": dark["syntax_function"],
        "number": dark["syntax_number"],
        "comment": dark["syntax_comment"],
        "plain": dark["editor_foreground"],
        "punct": dark["text_secondary"],
    }
    lines: list[list[tuple[str, str]]] = [
        [("// Ink & Lumen · palette constants", "comment")],
        [
            ("pub const ", "keyword"),
            ("ACCENT", "plain"),
            (": ", "punct"),
            ("Color", "function"),
            (" = ", "plain"),
            ("Color", "function"),
            ("::", "punct"),
            ("rgb", "function"),
            ("(", "punct"),
            ("0x8A, 0xA8, 0xFF", "number"),
            (");", "punct"),
        ],
        [
            ("pub const ", "keyword"),
            ("AMBER", "plain"),
            (": ", "punct"),
            ("Color", "function"),
            (" = ", "plain"),
            ("Color", "function"),
            ("::", "punct"),
            ("rgb", "function"),
            ("(", "punct"),
            ("0xFF, 0xC5, 0x6E", "number"),
            (");", "punct"),
        ],
        [],
        [("impl ", "keyword"), ("Theme", "function"), (" {", "punct")],
        [
            ("    pub fn ", "keyword"),
            ("focus_ring", "function"),
            ("(", "punct"),
            ("&self", "keyword"),
            (") -> ", "punct"),
            ("FocusRing", "function"),
            (" {", "punct"),
        ],
        [("        ", "plain"), ("FocusRing", "function"), (" {", "punct")],
        [
            ("            width: ", "plain"),
            ("2", "number"),
            (", offset: ", "plain"),
            ("2", "number"),
            (",", "punct"),
        ],
        [
            ("            color: ", "plain"),
            ("self", "keyword"),
            (".", "punct"),
            ("palette", "plain"),
            (".", "punct"),
            ("focus_ring", "plain"),
            (",", "punct"),
        ],
        [("        }", "punct")],
        [("    }", "punct")],
    ]
    for index, segments in enumerate(lines, start=1):
        baseline = 624 + (index - 1) * 20
        parts.append(svg_text(384, baseline, str(index), "code", dark["syntax_comment"], anchor="end"))
        if segments:
            parts.append(
                svg_rich_text(
                    402,
                    baseline,
                    [(text, colors[key]) for text, key in segments],
                    "code",
                    dark["editor_foreground"],
                )
            )
    parts.append(svg_line(344, 838, 1052, 838, dark["border_subtle"], opacity=0.7))
    parts.append(svg_text(360, 850, "Ln 4, Col 18", "caption", dark["syntax_comment"]))
    parts.append(svg_text(1036, 850, "Ink & Lumen", "caption", dark["syntax_comment"], anchor="end"))
    return parts


def render_main_window(tokens: dict) -> list[str]:
    dark = tokens["palettes"]["dark"]
    x, y, w, h = MAIN_WINDOW
    parts: list[str] = [
        '<g filter="url(#shadow-dark-high)">',
        svg_rect(x, y, w, h, dark["surface"], rx=16),
        "</g>",
        '<g clip-path="url(#clip-window)">',
        svg_rect(x, y, w, 44, dark["surface_raised"]),
        svg_line(x, y + 44, x + w, y + 44, dark["border_subtle"]),
        svg_circle(116, 248, 5, fill=dark["danger"]),
        svg_circle(132, 248, 5, fill=dark["warning"]),
        svg_circle(148, 248, 5, fill=dark["success"]),
        svg_text(586, 253, "Aux Notes — Design Review", "label", dark["text_secondary"], anchor="middle"),
        icon(tokens, "sidebar", 1022, 248, dark["text_muted"]),
        icon(tokens, "search", 1050, 248, dark["text_muted"]),
    ]
    parts.extend(render_sidebar(tokens))
    parts.extend(render_content(tokens))
    parts.append("</g>")
    parts.append(svg_rect(x, y, w, h, "none", rx=16, stroke=dark["border"], stroke_width=1))
    return parts


def render_content(tokens: dict) -> list[str]:
    dark = tokens["palettes"]["dark"]
    parts = [
        svg_text(344, 304, "DESIGN SYSTEM · 01", "overline", dark["teal"]),
        svg_text(1052, 304, "Edited 2m ago", "caption", dark["text_muted"], anchor="end"),
        svg_text(344, 342, "Calm by default.", "title", dark["text_primary"]),
        svg_text(
            344,
            370,
            "Ink surfaces hold the work steady while luminous accents carry attention.",
            "body",
            dark["text_secondary"],
        ),
        svg_text(
            344,
            392,
            "Warm amber appears only where a person must pause and decide.",
            "body",
            dark["text_secondary"],
        ),
    ]
    badges = [
        ("Draft", dark["surface_hover"], dark["text_secondary"]),
        ("Selected", dark["accent_subtle"], dark["accent"]),
        ("Synced", dark["success_subtle"], dark["success"]),
        ("Review", dark["warning_subtle"], dark["warning"]),
        ("Blocked", dark["danger_subtle"], dark["danger"]),
    ]
    badge_x = 344
    for label, fill, text_fill in badges:
        parts.extend(badge_parts(badge_x, 410, label, fill, text_fill))
        badge_x += int(len(label) * 6.72 + 20) + 8

    primary_x, primary_y, primary_w, primary_h = 356, 454, 90, 36
    parts.append(
        svg_rect(primary_x - 4, primary_y - 4, primary_w + 8, primary_h + 8, "none", rx=11, stroke=dark["focus_ring"], stroke_width=2)
    )
    parts.append(svg_rect(primary_x, primary_y, primary_w, primary_h, dark["accent"], rx=8))
    parts.append(svg_text(primary_x + primary_w / 2, 477, "Approve", "label", dark["on_accent"], anchor="middle"))
    parts.append(
        svg_rect(462, 454, 84, 36, dark["surface_raised"], rx=8, stroke=dark["border_strong"], stroke_width=1)
    )
    parts.append(svg_text(504, 477, "Review", "label", dark["text_primary"], anchor="middle"))
    parts.append(svg_text(593, 477, "Dismiss", "label", dark["text_secondary"], anchor="middle"))
    parts.append(svg_rect(646, 454, 66, 36, dark["surface_sunken"], rx=8))
    parts.append(svg_text(679, 477, "Sync", "label", dark["text_disabled"], anchor="middle"))

    parts.append(svg_rect(344, 516, 372, 36, dark["surface_sunken"], rx=8, stroke=dark["border_strong"]))
    parts.append(icon(tokens, "search", 364, 534, dark["text_muted"]))
    parts.append(svg_text(378, 539, "Search tokens, commands, files…", "body", dark["text_muted"]))
    parts.append(svg_rect(680, 523, 26, 22, dark["surface_hover"], rx=6, stroke=dark["border_subtle"]))
    parts.append(svg_text(693, 538, "⌘K", "caption", dark["text_secondary"], anchor="middle"))
    parts.append(
        svg_text(
            736,
            539,
            "WCAG AA verified · 3 appearances",
            "caption",
            dark["text_muted"],
        )
    )
    parts.extend(render_editor(tokens))
    return parts


def render_command_palette(tokens: dict) -> list[str]:
    dark = tokens["palettes"]["dark"]
    x, y, w, h = PALETTE_WINDOW
    parts = [
        '<g filter="url(#shadow-dark-overlay)">',
        svg_rect(x, y, w, h, dark["surface_overlay"], rx=16, stroke=dark["border_strong"]),
        "</g>",
        '<g clip-path="url(#clip-palette)">',
        icon(tokens, "search", 1134, 278, dark["teal"]),
        svg_text(1152, 284, "Jump to a command…", "subheading", dark["text_primary"]),
        svg_rect(1632, 264, 48, 24, dark["surface_sunken"], rx=6, stroke=dark["border_subtle"]),
        svg_text(1656, 280, "esc", "caption", dark["text_muted"], anchor="middle"),
        svg_line(x, 308, x + w, 308, dark["border_subtle"]),
        svg_text(1128, 336, "SUGGESTED", "overline", dark["text_muted"]),
    ]
    rows = [
        ("Open Design Tokens", "grid", "↵", True),
        ("Toggle Terminal", "terminal", "⌘`", False),
        ("Switch Appearance: Light", "sun", "⇧⌘L", False),
        ("Focus Mode", "focus", "⌘.", False),
        ("Open Command Palette", "sparkle", "⌘K", False),
    ]
    row_y = 346
    for label, icon_name, shortcut, selected in rows:
        if selected:
            parts.append(svg_rect(1124, row_y, 560, 42, dark["accent_subtle"], rx=6))
            parts.append(svg_rect(1128, row_y + 9, 3, 24, dark["accent"], rx=1.5))
        icon_color = dark["accent"] if selected else dark["text_muted"]
        parts.append(icon(tokens, icon_name, 1158, row_y + 21, icon_color))
        parts.append(
            svg_text(
                1180,
                row_y + 26,
                label,
                "body",
                dark["text_primary"] if selected else dark["text_secondary"],
            )
        )
        shortcut_w = max(30, int(len(shortcut) * 6.4 + 16))
        shortcut_x = 1684 - shortcut_w
        parts.append(
            svg_rect(shortcut_x, row_y + 10, shortcut_w, 22, dark["surface_sunken"], rx=6, stroke=dark["border_subtle"])
        )
        parts.append(svg_text(shortcut_x + shortcut_w / 2, row_y + 25, shortcut, "caption", dark["text_muted"], anchor="middle"))
        row_y += 46
    parts.append(svg_line(x, 588, x + w, 588, dark["border_subtle"]))
    parts.append(svg_text(1128, 622, "↑↓ Navigate   ↵ Open   esc Close", "caption", dark["text_muted"]))
    parts.append(svg_circle(1586, 618, 3, fill=dark["teal"]))
    parts.append(svg_text(1680, 622, "AuxOS Command", "caption", dark["teal"], anchor="end"))
    parts.append("</g>")
    parts.append(svg_rect(x, y, w, h, "none", rx=16, stroke=dark["border_strong"], stroke_width=1))
    return parts


def render_terminal(tokens: dict) -> list[str]:
    dark = tokens["palettes"]["dark"]
    x, y, w, h = TERMINAL_WINDOW
    parts = [
        '<g filter="url(#shadow-dark-medium)">',
        svg_rect(x, y, w, h, dark["terminal_background"], rx=12, stroke=dark["border"]),
        "</g>",
        '<g clip-path="url(#clip-terminal)">',
        svg_rect(x, y, w, 34, dark["terminal_background"]),
        svg_circle(1124, 697, 4, fill=dark["border_strong"], opacity=0.75),
        svg_circle(1138, 697, 4, fill=dark["border_strong"], opacity=0.5),
        svg_circle(1152, 697, 4, fill=dark["border_strong"], opacity=0.35),
        svg_text(1168, 702, "term — auxos", "caption", dark["text_muted"]),
        svg_text(1684, 702, "zsh", "caption", dark["syntax_comment"], anchor="end"),
        svg_line(x, 714, x + w, 714, dark["border_subtle"]),
    ]
    foreground = dark["terminal_foreground"]
    prompt = dark["teal"]
    lines = [
        [(1124, 742, [("❯ ", prompt), ("aux theme preview --check", foreground)])],
        [(1124, 762, [("  ✓ style guide verified · 213 contrast checks", dark["success"])])],
        [(1124, 782, [("  ✓ tokens.json locked to Rust constants", dark["success"])])],
        [(1124, 802, [("❯ ", prompt), ("cargo test -p auxos-theme", foreground)])],
        [(1124, 822, [("  test result: ok · 11 passed · 0 failed", dark["text_secondary"])])],
    ]
    for line in lines:
        for line_x, baseline, segments in line:
            parts.append(svg_rich_text(line_x, baseline, segments, "code", foreground))
    parts.append(svg_rich_text(1124, 842, [("❯ ", prompt)], "code", foreground))
    parts.append(svg_rect(1150, 830, 8, 15, dark["accent"], rx=1, opacity=0.9))
    parts.append("</g>")
    parts.append(svg_rect(x, y, w, h, "none", rx=12, stroke=dark["border"], stroke_width=1))
    return parts


def render_hero(tokens: dict) -> list[str]:
    dark = tokens["palettes"]["dark"]
    x, y, w, h = HERO
    cx, cy, cw, ch = HERO
    parts = [
        '<g clip-path="url(#clip-hero)">',
        svg_rect(x, y, w, h, "url(#poster-bg)"),
        f'<ellipse cx="{fmt(x + 250)}" cy="{fmt(y + 40)}" rx="560" ry="360" fill="url(#glow-indigo)"/>',
        f'<ellipse cx="{fmt(x + w - 180)}" cy="{fmt(y + 90)}" rx="500" ry="340" fill="url(#glow-teal)"/>',
        f'<ellipse cx="{fmt(x + 1060)}" cy="{fmt(y + h)}" rx="460" ry="260" fill="url(#glow-amber)"/>',
        svg_rect(x, y, w, h, "url(#dots)"),
    ]
    for radius in (180, 260, 340):
        parts.append(
            svg_circle(120, 930, radius, stroke=dark["accent"], stroke_width=1, opacity=0.10)
        )
    for radius in (150, 220):
        parts.append(
            svg_circle(1670, 130, radius, stroke=dark["teal"], stroke_width=1, opacity=0.12)
        )
    parts.extend(render_desktop_panel(tokens))
    parts.extend(render_main_window(tokens))
    parts.extend(render_command_palette(tokens))
    parts.extend(render_terminal(tokens))
    parts.append("</g>")
    parts.append(svg_rect(x, y, w, h, "none", rx=24, stroke=dark["border"], stroke_width=1))
    return parts


def card_shell(tokens: dict, rect: tuple[int, int, int, int], kicker: str, title: str) -> list[str]:
    dark = tokens["palettes"]["dark"]
    x, y, w, _ = rect
    return [
        svg_rect(x, y, w, rect[3], dark["surface"], rx=20, stroke=dark["border"]),
        svg_text(x + 24, y + 38, kicker, "overline", dark["teal"]),
        svg_text(x + 24, y + 68, title, "heading", dark["text_primary"]),
    ]


def render_typography_card(tokens: dict) -> list[str]:
    dark = tokens["palettes"]["dark"]
    x, y, w, h = TYPOGRAPHY_CARD
    parts = card_shell(tokens, TYPOGRAPHY_CARD, "TYPOGRAPHY", "A hierarchy that breathes")
    right = x + w - 24
    parts += [
        svg_text(x + 24, 1064, "AuxOS", "display", dark["text_primary"]),
        svg_text(right, 1064, "Display · 32/40 · 700", "caption", dark["text_muted"], anchor="end"),
        svg_text(x + 24, 1104, "Calm by default.", "title", dark["text_primary"]),
        svg_text(right, 1104, "Title · 24/32 · 600", "caption", dark["text_muted"], anchor="end"),
        svg_text(x + 24, 1136, "Luminous accents, quiet surfaces.", "heading", dark["text_primary"]),
        svg_text(right, 1136, "Heading · 20/28 · 600", "caption", dark["text_muted"], anchor="end"),
        svg_text(x + 24, 1166, "Ink surfaces keep the work steady while", "body", dark["text_secondary"]),
        svg_text(x + 24, 1188, "luminous accents carry attention.", "body", dark["text_secondary"]),
        svg_text(right, 1166, "Body · 14/22 · 400", "caption", dark["text_muted"], anchor="end"),
        svg_text(x + 24, 1224, "Label", "label", dark["text_primary"]),
        svg_text(x + 90, 1224, "Caption", "caption", dark["text_muted"]),
        svg_text(x + 182, 1224, "OVERLINE", "overline", dark["teal"]),
        svg_text(x + 300, 1224, "BodyStrong", "body_strong", dark["text_primary"]),
    ]
    code = [
        ("let ink = ", dark["editor_foreground"]),
        ("Ink", dark["syntax_function"]),
        ("::", dark["text_secondary"]),
        ("indigo", dark["syntax_function"]),
        ("();", dark["text_secondary"]),
    ]
    parts.append(svg_rich_text(x + 24, 1260, code, "code", dark["editor_foreground"]))
    parts.append(svg_text(right, 1260, "Code · 13/20 · 400", "caption", dark["text_muted"], anchor="end"))
    return parts


def render_shape_card(tokens: dict) -> list[str]:
    dark = tokens["palettes"]["dark"]
    x, y, w, h = SHAPE_CARD
    parts = card_shell(tokens, SHAPE_CARD, "SPACE · SHAPE · DEPTH", "Tokens with a rhythm")
    left = x + 24
    right = x + w - 24
    parts.append(svg_text(left, 1044, "SPACING · PX", "overline", dark["text_muted"]))
    spacing = tokens["spacing"]
    values = [spacing[name] for name in ["xxs", "xs", "sm", "md", "lg", "xl", "x2l", "x3l", "x4l"]]
    cursor = left
    for value in values:
        parts.append(svg_rect(cursor, 1054, value, 8, dark["accent"], rx=min(4, value / 2)))
        parts.append(svg_text(cursor, 1082, str(value), "caption", dark["text_muted"]))
        cursor += value + 16

    parts.append(svg_text(left, 1118, "RADIUS", "overline", dark["text_muted"]))
    radii = [("none", 0), ("xs", tokens["radius"]["xs"]), ("sm", tokens["radius"]["sm"]), ("md", tokens["radius"]["md"]), ("lg", tokens["radius"]["lg"]), ("xl", tokens["radius"]["xl"]), ("full", 22)]
    for index, (name, radius) in enumerate(radii):
        box_x = left + index * 64
        parts.append(
            svg_rect(box_x, 1128, 56, 44, dark["surface_raised"], rx=radius, stroke=dark["border"], stroke_width=1)
        )
        parts.append(svg_text(box_x + 28, 1190, name, "caption", dark["text_muted"], anchor="middle"))

    tiles = [("low", "shadow-dark-low"), ("medium", "shadow-dark-medium"), ("high", "shadow-dark-high"), ("overlay", "shadow-dark-overlay")]
    for index, (name, shadow_id) in enumerate(tiles):
        tile_x = left + index * 84
        tile = svg_rect(tile_x, 1212, 74, 36, dark["surface_raised"], rx=8, stroke=dark["border_subtle"], extra=f'filter="url(#{shadow_id})"')
        parts.append(tile)
        parts.append(svg_text(tile_x + 37, 1235, name, "caption", dark["text_secondary"], anchor="middle"))
    focus_x, focus_y, focus_w, focus_h = 1012, 1212, 84, 36
    parts.append(
        svg_rect(focus_x - 4, focus_y - 4, focus_w + 8, focus_h + 8, "none", rx=11, stroke=dark["focus_ring"], stroke_width=2)
    )
    parts.append(svg_rect(focus_x, focus_y, focus_w, focus_h, dark["accent"], rx=8))
    parts.append(svg_text(focus_x + focus_w / 2, 1235, "Focus", "label", dark["on_accent"], anchor="middle"))
    parts.append(svg_text(left, 1272, "elevation · low → overlay", "caption", dark["text_muted"]))
    parts.append(svg_text(right, 1272, "focus ring · 2 px + 2 px offset", "caption", dark["text_muted"], anchor="end"))
    return parts


def render_motion_card(tokens: dict) -> list[str]:
    dark = tokens["palettes"]["dark"]
    x, y, w, h = MOTION_CARD
    parts = card_shell(tokens, MOTION_CARD, "MOTION", "Calm, deliberate, interruptible")
    left = x + 24
    motion = tokens["motion"]
    names = ["linear", "standard", "emphasized", "decelerate", "accelerate"]
    labels = ["Linear", "Standard", "Emphasized", "Decelerate", "Accelerate"]
    for index, (name, label) in enumerate(zip(names, labels)):
        box_x = left + index * 98
        box_y = 1036
        box_w, box_h = 88, 72
        parts.append(svg_rect(box_x, box_y, box_w, box_h, dark["surface_raised"], rx=8, stroke=dark["border_subtle"]))
        start_x, end_x = box_x + 12, box_x + 76
        start_y, end_y = box_y + 56, box_y + 16
        c1, c2 = motion["easings"][name][:2], motion["easings"][name][2:]
        control_x1 = start_x + (end_x - start_x) * c1[0] / 1000
        control_y1 = start_y - (start_y - end_y) * c1[1] / 1000
        control_x2 = start_x + (end_x - start_x) * c2[0] / 1000
        control_y2 = start_y - (start_y - end_y) * c2[1] / 1000
        parts.append(svg_line(start_x, start_y, end_x, end_y, dark["border"], 1, opacity=0.6, dash="3 4"))
        parts.append(
            svg_path(
                f"M{fmt(start_x)} {fmt(start_y)} C{fmt(control_x1)} {fmt(control_y1)} {fmt(control_x2)} {fmt(control_y2)} {fmt(end_x)} {fmt(end_y)}",
                stroke=dark["accent"],
                stroke_width=2,
            )
        )
        parts.append(svg_text(box_x + box_w / 2, 1128, label, "caption", dark["text_muted"], anchor="middle"))

    parts.append(svg_text(left, 1154, "DURATIONS · MS", "overline", dark["text_muted"]))
    duration_rows = [
        (left, 1174, "fast", "fast"),
        (left, 1194, "normal", "normal"),
        (left + 256, 1174, "slow", "slow"),
        (left + 256, 1194, "deliberate", "deliberate"),
    ]
    for column_x, baseline, label, name in duration_rows:
        milliseconds = motion["durations"][name]
        parts.append(svg_text(column_x, baseline, label, "caption", dark["text_secondary"]))
        bar_x, bar_w = column_x + 70, 110
        parts.append(svg_rect(bar_x, baseline - 8, bar_w, 5, dark["surface_hover"], rx=2.5))
        fill_w = max(2, bar_w * milliseconds / motion["durations"]["deliberate"])
        parts.append(svg_rect(bar_x, baseline - 8, fill_w, 5, dark["accent"], rx=2.5))
        parts.append(svg_text(column_x + 238, baseline, f"{milliseconds} ms", "caption", dark["text_muted"], anchor="end"))

    parts.append(svg_text(left, 1220, "SPRINGS", "overline", dark["text_muted"]))
    for index, (name, label) in enumerate([("snappy", "Snappy"), ("calm", "Calm"), ("gentle", "Gentle")]):
        pill_x = left + index * 164
        spring = motion["springs"][name]
        parts.append(svg_rect(pill_x, 1230, 152, 26, dark["surface_raised"], rx=13, stroke=dark["border_subtle"]))
        parts.append(
            svg_text(
                pill_x + 76,
                1247,
                f"{label} · {spring['settle_ms']} ms",
                "caption",
                dark["text_secondary"],
                anchor="middle",
            )
        )
    parts.append(svg_circle(left + 6, 1268, 3, fill=dark["teal"]))
    parts.append(
        svg_text(
            left + 16,
            1272,
            "Reduced motion collapses every duration and spring to 0 ms.",
            "caption",
            dark["text_muted"],
        )
    )
    return parts


def render_dark_palette_card(tokens: dict) -> list[str]:
    dark = tokens["palettes"]["dark"]
    x, y, w, h = DARK_PALETTE_CARD
    parts = card_shell(tokens, DARK_PALETTE_CARD, "PALETTE · DARK", "Deep ink, luminous signal")
    parts.append(svg_text(x + w - 24, 1394, "49 semantic roles", "caption", dark["text_muted"], anchor="end"))
    palette = tokens["palettes"]["dark"]
    for index, (name, value) in enumerate(palette.items()):
        column = index % 3
        row = index // 3
        entry_x = x + 24 + column * 262
        row_top = 1420 + row * 35
        entry_right = entry_x + 248
        r, g, b, a = parse_color(value)
        if a < 255:
            parts.append(svg_rect(entry_x, row_top, 22, 22, dark["surface_raised"], rx=6, stroke=dark["border_subtle"]))
            parts.append(svg_rect(entry_x, row_top, 22, 22, hex6(r, g, b), rx=6, opacity=a / 255))
        else:
            parts.append(svg_rect(entry_x, row_top, 22, 22, rgb6(value), rx=6, stroke=dark["border_subtle"]))
        parts.append(svg_text(entry_x + 30, row_top + 16, name, "caption", dark["text_secondary"]))
        parts.append(svg_text(entry_right, row_top + 16, value.upper(), "code", dark["text_muted"], anchor="end"))
    return parts


def swatch_strip(palette: dict[str, str], x: float, y: float) -> list[str]:
    parts: list[str] = []
    swatch, gap = 23, 8
    for index, name in enumerate(PREVIEW_TOKENS):
        column = index % 12
        row = index // 12
        sx = x + column * (swatch + gap)
        sy = y + row * (swatch + 6)
        parts.append(
            svg_rect(sx, sy, swatch, 22, rgb6(palette[name]), rx=5, stroke=palette["border_strong"], stroke_width=1)
        )
    return parts


def render_light_card(tokens: dict) -> list[str]:
    dark = tokens["palettes"]["dark"]
    light = tokens["palettes"]["light"]
    x, y, w, h = LIGHT_CARD
    parts = [
        svg_rect(x, y, w, h, dark["surface"], rx=20, stroke=dark["border"]),
        svg_text(x + 24, y + 38, "LIGHT · DAYLIGHT SLATE", "overline", dark["teal"]),
        svg_text(x + 24, y + 68, "Crisp, airy, focused", "heading", dark["text_primary"]),
    ]
    wx, wy, ww, wh = LIGHT_WINDOW
    parts += [
        '<g filter="url(#shadow-light-high)">',
        svg_rect(wx, wy, ww, wh, light["surface"], rx=12),
        "</g>",
        '<g clip-path="url(#clip-light-window)">',
        svg_rect(wx, wy, ww, 28, light["surface_raised"]),
        svg_line(wx, wy + 28, wx + ww, wy + 28, light["border_subtle"]),
        svg_circle(946, 1428, 3.5, fill=light["border_strong"]),
        svg_circle(958, 1428, 3.5, fill=light["border_strong"], opacity=0.6),
        svg_circle(970, 1428, 3.5, fill=light["border_strong"], opacity=0.35),
        svg_text(wx + ww / 2, 1432, "Notes", "label", light["text_secondary"], anchor="middle"),
        svg_text(944, 1468, "Calm in daylight", "subheading", light["text_primary"]),
        svg_text(944, 1486, "Slate surfaces, deep indigo focus,", "caption", light["text_secondary"]),
        svg_text(944, 1502, "warm amber highlights.", "caption", light["text_secondary"]),
        svg_rect(940, 1514, 96, 36, "none", rx=9, stroke=light["focus_ring"], stroke_width=2),
        svg_rect(944, 1518, 88, 28, light["accent"], rx=6),
        svg_text(988, 1537, "Approve", "label", light["on_accent"], anchor="middle"),
        svg_rect(1042, 1518, 82, 28, light["surface_raised"], rx=6, stroke=light["border_strong"], stroke_width=1),
        svg_text(1083, 1537, "Review", "label", light["text_primary"], anchor="middle"),
    ]
    parts += badge_parts(1136, 1521, "Synced", light["success_subtle"], light["success"])
    parts += [
        "</g>",
        svg_rect(wx, wy, ww, wh, "none", rx=12, stroke=light["border"], stroke_width=1),
        svg_text(x + 24, 1586, "KEY TOKENS · 24", "overline", dark["text_muted"]),
    ]
    parts += swatch_strip(light, x + 24, 1594)
    return parts


def render_hc_card(tokens: dict) -> list[str]:
    dark = tokens["palettes"]["dark"]
    hc = tokens["palettes"]["high_contrast"]
    x, y, w, h = HC_CARD
    parts = [
        svg_rect(x, y, w, h, dark["surface"], rx=20, stroke=dark["border"]),
        svg_text(x + 24, y + 38, "HIGH CONTRAST · SIGNAL", "overline", dark["teal"]),
        svg_text(x + 24, y + 68, "Unmistakable by design", "heading", dark["text_primary"]),
    ]
    wx, wy, ww, wh = HC_WINDOW
    parts += [
        '<g clip-path="url(#clip-hc-window)">',
        svg_rect(wx, wy, ww, wh, hc["surface"]),
        svg_line(wx, wy + 28, wx + ww, wy + 28, hc["border_strong"], 1),
        svg_circle(1370, 1428, 3.5, stroke=hc["text_primary"], stroke_width=1.4),
        svg_circle(1382, 1428, 3.5, stroke=hc["text_primary"], stroke_width=1.4),
        svg_circle(1394, 1428, 3.5, stroke=hc["text_primary"], stroke_width=1.4),
        svg_text(wx + ww / 2, 1432, "Protected prompt", "label", hc["text_primary"], anchor="middle"),
        svg_text(1368, 1468, "Signal over decoration.", "subheading", hc["text_primary"]),
        svg_text(1368, 1486, "Pure black, white type, yellow action,", "caption", hc["text_muted"]),
        svg_text(1368, 1502, "cyan focus, no shadows.", "caption", hc["text_muted"]),
        svg_rect(1364, 1514, 96, 36, "none", rx=9, stroke=hc["focus_ring"], stroke_width=2),
        svg_rect(1368, 1518, 88, 28, hc["accent"], rx=6),
        svg_text(1412, 1537, "Approve", "label", hc["on_accent"], anchor="middle"),
        svg_rect(1466, 1518, 82, 28, hc["surface"], rx=6, stroke=hc["border_strong"], stroke_width=2),
        svg_text(1507, 1537, "Cancel", "label", hc["text_primary"], anchor="middle"),
        svg_rect(1560, 1521, 100, 22, hc["protected_background"], rx=11, stroke=hc["protected_border"], stroke_width=1.5),
        svg_text(1610, 1536, "PROTECTED", "overline", hc["protected_foreground"], anchor="middle"),
        "</g>",
        svg_rect(wx, wy, ww, wh, "none", rx=12, stroke=hc["border_strong"], stroke_width=2),
        svg_text(x + 24, 1586, "KEY TOKENS · 24", "overline", dark["text_muted"]),
    ]
    parts += swatch_strip(hc, x + 24, 1594)
    return parts


def render_contrast_card(tokens: dict) -> list[str]:
    dark = tokens["palettes"]["dark"]
    x, y, w, h = CONTRAST_CARD
    parts = card_shell(tokens, CONTRAST_CARD, "VERIFIED CONTRAST", "WCAG math, enforced in Rust")
    left = x + 24
    right = x + w - 24
    parts.append(svg_text(right, 1758, "Q30 fixed point · zero floats", "caption", dark["text_muted"], anchor="end"))
    columns = [("dark", 1337, "DARK"), ("light", 1487, "LIGHT"), ("high_contrast", 1637, "HIGH CONTRAST")]
    parts.append(svg_text(left, 1790, "PAIR", "overline", dark["text_muted"]))
    for _, center, label in columns:
        parts.append(svg_text(center, 1790, label, "overline", dark["text_muted"], anchor="middle"))
    parts.append(svg_line(left, 1802, right, 1802, dark["border_subtle"]))
    rows = [
        ("Primary on surface", "text_primary", "surface", dark["text_primary"]),
        ("Secondary on surface", "text_secondary", "surface", dark["text_secondary"]),
        ("Muted on canvas", "text_muted", "canvas", dark["text_muted"]),
        ("On-accent on accent", "on_accent", "accent", dark["accent"]),
        ("Focus ring on canvas", "focus_ring", "canvas", dark["focus_ring"]),
        ("Protected prompt", "protected_foreground", "protected_background", dark["highlight"]),
    ]
    for index, (label, foreground, background, dot) in enumerate(rows):
        top = 1810 + index * 28
        if index % 2 == 0:
            parts.append(svg_rect(left - 8, top - 2, right - left + 16, 26, dark["surface_raised"], rx=6))
        parts.append(svg_circle(left + 6, top + 12, 3, fill=dot))
        parts.append(svg_text(left + 18, top + 19, label, "body", dark["text_secondary"]))
        for name, center, _ in columns:
            palette = tokens["palettes"][name]
            ratio = contrast_ratio_x100(palette[foreground], palette[background])
            parts.append(svg_text(center, top + 18, format_ratio(ratio), "code", dark["text_primary"], anchor="middle"))
    parts.append(
        svg_text(
            left,
            1998,
            "Every pair is verified by Rust contract tests, the manifest test, and this generator.",
            "caption",
            dark["text_muted"],
        )
    )
    parts.append(
        svg_text(
            left,
            2018,
            "AA ≥ 4.5:1 · AAA ≥ 7:1 · High contrast ≥ 15:1 body text · RTL start/end · Scale 50–300%",
            "caption",
            dark["text_muted"],
        )
    )
    return parts


def render_footer(tokens: dict) -> list[str]:
    dark = tokens["palettes"]["dark"]
    return [
        svg_line(64, 2068, 1736, 2068, dark["border_subtle"]),
        brand_mark(tokens, 64, 2076, 22),
        svg_text(98, 2092, "AuxOS Design System · Ink & Lumen", "label", dark["text_secondary"]),
        svg_text(
            1736,
            2092,
            "Deterministic preview · generated from fixtures/tokens.json",
            "caption",
            dark["text_muted"],
            anchor="end",
        ),
    ]


def render_svg(tokens: dict) -> str:
    dark = tokens["palettes"]["dark"]
    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{HEIGHT}" viewBox="0 0 {WIDTH} {HEIGHT}" role="img">',
        "<title>AuxOS Design System — Ink &amp; Lumen</title>",
        "<desc>Deterministic style guide for the AuxOS desktop theme: dark, light, and high-contrast palettes, typography, shape, motion, and WCAG contrast verification.</desc>",
        build_defs(tokens),
        svg_rect(0, 0, WIDTH, HEIGHT, "url(#poster-bg)"),
        f'<ellipse cx="160" cy="40" rx="620" ry="360" fill="url(#glow-indigo)" opacity="0.55"/>',
        f'<ellipse cx="1660" cy="260" rx="520" ry="340" fill="url(#glow-teal)" opacity="0.35"/>',
        svg_rect(0, 0, WIDTH, HEIGHT, "url(#dots)"),
    ]
    parts.extend(render_header(tokens))
    parts.extend(render_hero(tokens))
    parts.extend(render_typography_card(tokens))
    parts.extend(render_shape_card(tokens))
    parts.extend(render_motion_card(tokens))
    parts.extend(render_dark_palette_card(tokens))
    parts.extend(render_light_card(tokens))
    parts.extend(render_hc_card(tokens))
    parts.extend(render_contrast_card(tokens))
    parts.extend(render_footer(tokens))
    parts.append("</svg>")
    return "\n".join(parts) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render the AuxOS deterministic style-guide SVG.")
    parser.add_argument("--check", action="store_true", help="verify fixtures/style_guide.svg matches generated output")
    args = parser.parse_args(argv)
    try:
        tokens, contrast_checks = load_tokens()
    except ValueError as error:
        print(f"token validation failed: {error}", file=sys.stderr)
        return 1
    rendered = render_svg(tokens)
    if args.check:
        if not SVG_PATH.exists():
            print(f"missing {SVG_PATH.relative_to(ROOT)}", file=sys.stderr)
            return 1
        current = SVG_PATH.read_text(encoding="utf-8")
        if current != rendered:
            print(
                f"style guide out of date; run python3 tools/render_preview.py (contrast checks: {contrast_checks})",
                file=sys.stderr,
            )
            return 1
        print(f"style guide OK · contrast_checks={contrast_checks} · bytes={len(rendered.encode('utf-8'))}")
        return 0
    SVG_PATH.parent.mkdir(parents=True, exist_ok=True)
    SVG_PATH.write_text(rendered, encoding="utf-8")
    print(
        f"wrote {SVG_PATH.relative_to(ROOT)} · contrast_checks={contrast_checks} · bytes={len(rendered.encode('utf-8'))}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
