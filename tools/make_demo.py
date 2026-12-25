"""Generate assets/demo-audit.svg from real SpecLeash audit output.

Runs `specleash audit examples/messy-api.json`, captures the actual
output, and renders it as a self-contained SVG terminal window so the
README demo is reproducible and never drifts from what the tool prints.

Usage: python3 tools/make_demo.py
"""

from __future__ import annotations

import html
import subprocess
import sys
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "assets" / "demo-audit.svg"
COMMAND = "specleash audit examples/messy-api.json"
WRAP = 104
FONT_SIZE = 13.5
CHAR_WIDTH = 8.1
LINE_HEIGHT = 19
PADDING = 22
HEADER = 40

BG = "#0B1220"
PANEL = "#0F172A"
BORDER = "#1E293B"
TEXT = "#CBD5E1"
MUTED = "#64748B"
AMBER = "#F59E0B"
RED = "#F87171"
GREEN = "#4ADE80"


def capture_output() -> list[str]:
    proc = subprocess.run(
        [sys.executable, "-m", "specleash", "audit", "examples/messy-api.json"],
        cwd=ROOT, capture_output=True, text=True, check=True,
    )
    lines: list[str] = []
    for raw in proc.stdout.rstrip("\n").splitlines():
        if len(raw) <= WRAP:
            lines.append(raw)
        else:
            indent = raw[: len(raw) - len(raw.lstrip())]
            wrapped = textwrap.wrap(
                raw, width=WRAP, subsequent_indent=indent + "    ",
                break_long_words=False, break_on_hyphens=False,
            )
            lines.extend(wrapped or [raw])
    return lines


def colour_for(line: str) -> str:
    stripped = line.strip()
    if stripped.startswith("SpecLeash audit:"):
        return "#F8FAFC"
    if stripped.startswith("[injection_like_description]"):
        return RED
    if stripped.startswith("["):
        return AMBER
    if "destructive" in line or "payment" in line or "admin" in line:
        return RED if "destructive" in line else AMBER
    if stripped.startswith(("Warnings", "Disabled by default", "Enabled by default",
                            "Readiness", "Operations")):
        return "#F8FAFC"
    return TEXT


def render(lines: list[str]) -> str:
    width = int(PADDING * 2 + WRAP * CHAR_WIDTH)
    height = int(HEADER + PADDING + (len(lines) + 1) * LINE_HEIGHT + PADDING)
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img" '
        f'aria-label="Terminal output of {html.escape(COMMAND)}">',
        f'<rect width="{width}" height="{height}" rx="12" fill="{BG}"/>',
        f'<rect x="0.5" y="0.5" width="{width - 1}" height="{height - 1}" rx="12" '
        f'fill="none" stroke="{BORDER}"/>',
        f'<rect width="{width}" height="{HEADER}" rx="12" fill="{PANEL}"/>',
        f'<rect y="{HEADER - 12}" width="{width}" height="12" fill="{PANEL}"/>',
    ]
    for index, colour in enumerate((RED, AMBER, GREEN)):
        parts.append(
            f'<circle cx="{PADDING + index * 20}" cy="{HEADER // 2}" r="6" fill="{colour}"/>'
        )
    parts.append(
        f'<text x="{width // 2}" y="{HEADER // 2 + 4}" text-anchor="middle" '
        f'font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" '
        f'font-size="12" fill="{MUTED}">specleash audit</text>'
    )
    y = HEADER + PADDING + FONT_SIZE
    parts.append(
        f'<text x="{PADDING}" y="{y:.0f}" xml:space="preserve" '
        f'font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" '
        f'font-size="{FONT_SIZE}">'
        f'<tspan fill="{AMBER}">$ </tspan>'
        f'<tspan fill="#F8FAFC">{html.escape(COMMAND)}</tspan></text>'
    )
    for line in lines:
        y += LINE_HEIGHT
        if not line.strip():
            continue
        parts.append(
            f'<text x="{PADDING}" y="{y:.0f}" xml:space="preserve" '
            f'font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" '
            f'font-size="{FONT_SIZE}" fill="{colour_for(line)}">'
            f'{html.escape(line)}</text>'
        )
    parts.append("</svg>")
    return "\n".join(parts) + "\n"


def main() -> int:
    lines = capture_output()
    OUT.write_text(render(lines), encoding="utf-8")
    print(f"Wrote {OUT.relative_to(ROOT)} from {len(lines)} lines of real audit output.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
