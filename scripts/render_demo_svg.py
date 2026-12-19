"""Render a real scan of examples/vulnerable as a terminal-window SVG for the README.

    python scripts/render_demo_svg.py

The output is produced by actually running the scanner, so the README image never
drifts from what the tool prints.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "assets" / "demo.svg"

COMMAND = ["kavach", "scan", "examples/vulnerable", "--min-severity", "critical"]
# Light theme, matching the banner and diagram.
FG = "#1f2328"
STYLES = {
    "1;97;41": ("#ffffff", "#cf222e", True),
    "1;31": ("#cf222e", None, True),
    "1;33": ("#9a6700", None, True),
    "36": ("#0969da", None, False),
    "2": ("#656d76", None, False),
    "1": ("#1f2328", None, True),
    "1;32": ("#1a7f37", None, True),
}
ANSI = re.compile(r"\x1b\[([0-9;]*)m")
CHAR_W, LINE_H, PAD_X, TOP = 8.4, 19, 22, 58


def run_scan() -> list[str]:
    env = {**os.environ, "FORCE_COLOR": "1", "PYTHONPATH": str(ROOT / "src")}
    proc = subprocess.run(  # noqa: S603 - fixed argv, our own CLI
        [sys.executable, "-m", "kavach", *COMMAND[1:], "--fail-on", "none"],
        cwd=ROOT, env=env, capture_output=True, text=True, check=True,
    )
    lines = proc.stdout.rstrip("\n").split("\n")
    # Keep the image readable: drop the per-finding "fix:" lines, the README links to the rules doc.
    return [ln for ln in lines if "fix:" not in ANSI.sub("", ln)]


def render_line(line: str, y: float) -> str:
    parts: list[str] = []
    x = PAD_X
    style = None
    pos = 0
    for m in list(ANSI.finditer(line)) + [None]:
        end = m.start() if m else len(line)
        text = line[pos:end]
        if text:
            fg, bg, bold = STYLES.get(style or "", (FG, None, False))
            width = len(text) * CHAR_W
            if bg:
                parts.append(f'<rect x="{x:.1f}" y="{y - 14:.1f}" width="{width:.1f}" height="18" rx="3" fill="{bg}"/>')
            weight = ' font-weight="700"' if bold else ""
            # textLength pins every run to the grid, so columns line up whichever monospace font the viewer has.
            parts.append(
                f'<text x="{x:.1f}" y="{y:.1f}" fill="{fg}"{weight} textLength="{width:.1f}" '
                f'lengthAdjust="spacing" xml:space="preserve">{escape(text)}</text>'
            )
            x += width
        if m:
            code = m.group(1)
            style = None if code in ("0", "") else code
            pos = m.end()
    return "\n    ".join(parts)


def main() -> None:
    lines = [f"\x1b[1;32m$\x1b[0m {' '.join(COMMAND)}", ""] + run_scan()
    longest = max(len(ANSI.sub("", ln)) for ln in lines)
    width = int(max(880, longest * CHAR_W + PAD_X * 2))
    height = TOP + len(lines) * LINE_H + 20
    body = "\n    ".join(render_line(ln, TOP + i * LINE_H) for i, ln in enumerate(lines) if ln)
    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-label="mcp-kavach scan output">
  <rect width="{width}" height="{height}" rx="12" fill="#ffffff"/>
  <path d="M0 12 a12 12 0 0 1 12 -12 h{width - 24} a12 12 0 0 1 12 12 v28 h-{width} z" fill="#f6f8fa"/>
  <line x1="0" y1="40" x2="{width}" y2="40" stroke="#d0d7de"/>
  <rect x="0.5" y="0.5" width="{width - 1}" height="{height - 1}" rx="12" fill="none" stroke="#d0d7de"/>
  <circle cx="22" cy="20" r="6" fill="#ff5f57"/><circle cx="42" cy="20" r="6" fill="#febc2e"/><circle cx="62" cy="20" r="6" fill="#28c840"/>
  <text x="{width / 2:.0f}" y="24" fill="#656d76" font-family="ui-sans-serif, system-ui, sans-serif" font-size="12" text-anchor="middle">mcp-kavach</text>
  <g font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, 'DejaVu Sans Mono', monospace" font-size="14">
    {body}
  </g>
</svg>
"""
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(svg, encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)} ({len(lines)} lines)")


if __name__ == "__main__":
    main()
