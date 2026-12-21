#!/usr/bin/env python3
"""Render ``assets/ainir-mcp-attack-demo.gif`` from a real run of ``ainir demo mcp-attack``.

The GIF is a recording of the demo's own output, not a mock-up: this script
runs the demo with colours on, then draws its lines into terminal-style frames.
It needs Pillow (``pip install pillow``), which AiNIR itself does not depend on.

    python scripts/render_mcp_attack_gif.py --out assets/ainir-mcp-attack-demo.gif
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ANSI = re.compile(r"\033\[([0-9;]*)m")
BACKGROUND = (22, 24, 29)
COLOURS = {
    "": (214, 218, 224),
    "1": (240, 242, 245),
    "2": (128, 135, 148),
    "1;31": (255, 107, 107),
    "1;32": (99, 214, 128),
    "1;33": (240, 196, 92),
    "1;36": (92, 200, 230),
}
FONT_CANDIDATES = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/Library/Fonts/Menlo.ttc",
    "C:/Windows/Fonts/consola.ttf",
]


def _spans(line: str) -> list[tuple[str, str]]:
    spans: list[tuple[str, str]] = []
    code = ""
    pos = 0
    for match in ANSI.finditer(line):
        if match.start() > pos:
            spans.append((code, line[pos:match.start()]))
        code = "" if match.group(1) in ("", "0") else match.group(1)
        pos = match.end()
    if pos < len(line):
        spans.append((code, line[pos:]))
    return spans


def _demo_lines() -> list[str]:
    with tempfile.TemporaryDirectory() as tmp:
        out_dir = Path(tmp) / "ainir_mcp_attack_demo"
        result = subprocess.run(
            [sys.executable, "-m", "ainir", "demo", "mcp-attack", "--out-dir", str(out_dir), "--color", "always"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        if result.returncode != 0:
            raise SystemExit(f"the demo failed:\n{result.stdout}\n{result.stderr}")
        text = result.stdout.replace(str(out_dir), "/tmp/ainir_mcp_attack_demo")
    lines = text.rstrip("\n").splitlines()
    # The receipt paths at the end are long and machine-specific; the GIF stops at the verdict.
    return [line for line in lines if "check them yourself" not in line and "--trusted-key" not in line]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", default="assets/ainir-mcp-attack-demo.gif")
    parser.add_argument("--rows", type=int, default=34)
    parser.add_argument("--cols", type=int, default=96)
    parser.add_argument("--font-size", type=int, default=15)
    args = parser.parse_args()

    font_path = next((p for p in FONT_CANDIDATES if Path(p).exists()), None)
    font = ImageFont.truetype(font_path, args.font_size) if font_path else ImageFont.load_default()
    char_w = int(font.getlength("M"))
    line_h = int(args.font_size * 1.35)
    pad = 18
    width = pad * 2 + char_w * args.cols
    height = pad * 2 + line_h * args.rows

    lines = ["\033[1;32m$\033[0m ainir demo mcp-attack", ""] + _demo_lines()
    frames: list[Image.Image] = []
    durations: list[int] = []

    def draw(visible: list[str]) -> Image.Image:
        image = Image.new("RGB", (width, height), BACKGROUND)
        pen = ImageDraw.Draw(image)
        for row, line in enumerate(visible[-args.rows:]):
            x = pad
            y = pad + row * line_h
            for code, text in _spans(line):
                pen.text((x, y), text, font=font, fill=COLOURS.get(code, COLOURS[""]))
                x += int(font.getlength(text))
        return image

    # A line and the dimmed lines that explain it appear together, as they would on screen.
    groups: list[int] = []
    for index, line in enumerate(lines, start=1):
        plain = ANSI.sub("", line)
        if groups and plain.startswith("          ") and plain.strip():
            groups[-1] = index
        else:
            groups.append(index)
    for end in groups:
        plain = ANSI.sub("", lines[end - 1] if end == 1 else next(l for l in lines[:end][::-1] if not ANSI.sub("", l).startswith("          ")))
        frames.append(draw(lines[:end]))
        if end == 1:
            durations.append(900)
        elif "REFUSED" in plain or "Result:" in plain or "CHANGED" in plain:
            durations.append(1600)
        elif "hidden in the note" in "".join(ANSI.sub("", l) for l in lines[:end][-5:]):
            durations.append(1800)
        elif plain.startswith(("1)", "2)")):
            durations.append(1100)
        elif plain.strip() == "":
            durations.append(120)
        else:
            durations.append(450)
    durations[-1] = 6000

    # One fixed palette: the background, each text colour, and blends between them for anti-aliasing.
    entries: list[tuple[int, int, int]] = [BACKGROUND]
    for colour in dict.fromkeys(COLOURS.values()):
        for step in range(1, 9):
            t = step / 8
            entries.append(tuple(round(b + (c - b) * t) for b, c in zip(BACKGROUND, colour)))  # type: ignore[misc]
    reference = Image.new("P", (1, 1))
    flat = [v for rgb in entries for v in rgb]
    reference.putpalette(flat + flat[:3] * (256 - len(entries)))
    palette_frames = [frame.quantize(palette=reference, dither=Image.Dither.NONE) for frame in frames]
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    palette_frames[0].save(out, save_all=True, append_images=palette_frames[1:], duration=durations, loop=0, optimize=True)
    print(f"wrote {out} ({len(frames)} frames, {out.stat().st_size // 1024} KiB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
