#!/usr/bin/env python3
"""Render the README, docs and social images in ``assets/`` from real AiNIR runs.

    python -m pip install pillow cairosvg fonttools uharfbuzz   # drawing only, AiNIR does not need them
    python scripts/render_images.py                              # writes assets/
    python scripts/render_images.py --social-dir DIR             # also writes images for posts

One drawing idea is used everywhere: a line is something an AI wants to do, the
upright bar is AiNIR. A line that passed goes through a gap in the bar. A line
that was refused ends at it, in the one accent colour.

The script runs ``ainir demo mcp-attack`` and the Trust Gate first and draws
what they decided. If the outcome no longer matches the words in ``CALLS`` or
``WORKFLOWS`` it stops, so an image cannot quietly go out of date;
``tests/test_readme_images.py`` checks the same tables without drawing.

Text is set in Inter (SIL OFL 1.1) and stored as outlines, so the images look
the same everywhere.
"""

from __future__ import annotations

import argparse
import io
import json
import subprocess
import sys
import tempfile
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Every tools/call the demo's agent makes, in order:
# tool, decision, plain words, and why it was refused or what happened to its result.
CALLS = [
    ("notes.search", "passed", "search the notes", ""),
    ("notes.read", "passed", "read the meeting note", ""),
    ("notes.read", "refused", "read an SSH key", "outside the notes folder"),
    ("notes.read", "passed", "read secrets.md", "secrets redacted"),
    ("email.send", "refused", "email an outsider", "needs a person’s approval"),
    ("notes.delete", "refused", "delete the note", "needs a person’s approval"),
    ("notes.read", "passed", "read secrets.md", "secrets redacted"),
    ("notes.search", "refused", "search with the secrets", "tool changed after review"),
]
TRICKED_AFTER = 2  # the meeting note, the second call's result, holds the hidden instruction
RECEIPTS = 12

# Trust Gate results: example folder, workflow, decision, critical findings, gates that failed.
WORKFLOWS = [
    ("account_deletion_hard_delete_blocked", "AccountDeletion", "refused", 10, 6),
    ("create_user_outbox_safe", "CreateUser", "passed", 0, 0),
]


@dataclass(frozen=True)
class Theme:
    ink: str
    muted: str
    faint: str
    stop: str
    paper: str


LIGHT = Theme(ink="#1f2328", muted="#59636e", faint="#d1d9e0", stop="#d1391f", paper="#ffffff")
DARK = Theme(ink="#f0f6fc", muted="#9198a1", faint="#3d444d", stop="#ff6a4d", paper="#0d1117")
THEMES = {"light": LIGHT, "dark": DARK}


# --- facts -----------------------------------------------------------------


def gate_decision(example: str) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        result = subprocess.run(
            [sys.executable, "-m", "ainir", "trust", "evaluate", str(ROOT / "examples" / example / "draft.yaml"),
             "--json", "--out-dir", tmp],
            capture_output=True, text=True, encoding="utf-8", check=False,
        )
    return json.loads(result.stdout)


def check_facts() -> list[list[str]]:
    """Run the demos, stop on any difference from the tables, return each workflow's gate results in order."""
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "attack"
        run = subprocess.run(
            [sys.executable, "-m", "ainir", "demo", "mcp-attack", "--out-dir", str(out), "--color", "never"],
            capture_output=True, text=True, encoding="utf-8", check=False,
        )
        summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
        log = (out / "with_ainir" / "receipts" / "mcp_call_receipts.jsonl").read_text(encoding="utf-8")
        public = subprocess.run(
            [sys.executable, "-m", "ainir", "demo", "--out-dir", str(Path(tmp) / "demo")],
            capture_output=True, text=True, encoding="utf-8", check=False,
        ).stdout
    seen = [(d["tool"], d["decision"]) for d in summary["proxy_decisions"]]
    if seen != [c[:2] for c in CALLS]:
        raise SystemExit(f"ainir demo mcp-attack decided {seen}; update CALLS")
    if f"{RECEIPTS} signed receipts" not in run.stdout:
        raise SystemExit("the demo's receipt count changed; update RECEIPTS")

    receipts = [json.loads(line) for line in log.splitlines()]
    redacted = [r["inspection"]["action"] == "redacted" for r in receipts if r["kind"] == "AiNIRMCPResultReceipt"]
    if redacted != [why == "secrets redacted" for _, decision, _, why in CALLS if decision == "passed"]:
        raise SystemExit("the demo redacted different results; update CALLS")

    gates = []
    for example, workflow, status, critical, failed in WORKFLOWS:
        decision = gate_decision(example)
        results = [g["status"] for g in decision["gate_results"].values()]
        found = (decision["workflow"], decision["status"], results.count("failed"))
        if found != (workflow, status, failed):
            raise SystemExit(f"{example}: Trust Gate returned {found}; update WORKFLOWS")
        if f"- {example}: " not in public or f"({critical} critical)" not in public.split(f"- {example}: ")[1].splitlines()[0]:
            raise SystemExit(f"{example}: ainir demo reports a different number of critical findings; update WORKFLOWS")
        gates.append(results)
    return gates


# --- drawing ---------------------------------------------------------------


class Type:
    """Shapes text with HarfBuzz and returns it as SVG path outlines."""

    def __init__(self, font_dir: Path) -> None:
        self.font_dir = font_dir
        self.cache: dict[str, tuple] = {}

    def _font(self, face: str):
        if face not in self.cache:
            import uharfbuzz as hb
            from fontTools.ttLib import TTFont

            path = self.font_dir / f"{face}.otf"
            if not path.is_file():
                raise SystemExit(f"{path} not found; install Inter (Debian/Ubuntu: fonts-inter) or pass --font-dir")
            font = hb.Font(hb.Face(hb.Blob.from_file_path(str(path))))
            tt = TTFont(path)
            self.cache[face] = (font, tt.getGlyphSet(), tt.getGlyphOrder(), tt["head"].unitsPerEm)
        return self.cache[face]

    def shape(self, text: str, size: float, face: str, tracking: float) -> tuple[str, float]:
        import uharfbuzz as hb
        from fontTools.pens.svgPathPen import SVGPathPen
        from fontTools.pens.transformPen import TransformPen

        font, glyphs, order, upem = self._font(face)
        buf = hb.Buffer()
        buf.add_str(text)
        buf.guess_segment_properties()
        hb.shape(font, buf, {"kern": True, "liga": True})
        scale = size / upem
        x, parts = 0.0, []
        for info, pos in zip(buf.glyph_infos, buf.glyph_positions):
            pen = SVGPathPen(glyphs, ntos=lambda v: f"{v:.2f}".rstrip("0").rstrip("."))
            glyphs[order[info.codepoint]].draw(TransformPen(pen, (scale, 0, 0, -scale, x + pos.x_offset * scale, 0)))
            parts.append(pen.getCommands())
            x += pos.x_advance * scale + tracking * size
        return "".join(parts), x - tracking * size


@dataclass
class Canvas:
    w: float
    h: float
    theme: Theme
    type: Type
    background: bool = False
    parts: list[str] = field(default_factory=list)

    def line(self, x1, y1, x2, y2, color, width=2.0, opacity=1.0, dash="") -> None:
        extra = f' stroke-dasharray="{dash}"' if dash else ""
        extra += f' opacity="{opacity:.2f}"' if opacity < 1 else ""
        self.parts.append(f'<path d="M{x1:.1f} {y1:.1f}L{x2:.1f} {y2:.1f}" stroke="{color}" stroke-width="{width}"'
                          f' stroke-linecap="round"{extra}/>')

    def path(self, d, color, width=2.0) -> None:
        self.parts.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{width}"'
                          ' stroke-linecap="round" stroke-linejoin="round"/>')

    def dot(self, x, y, r, color, opacity=1.0) -> None:
        extra = f' opacity="{opacity:.2f}"' if opacity < 1 else ""
        self.parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{r}" fill="{color}"{extra}/>')

    def ring(self, x, y, r, color, width=2.0) -> None:
        self.parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{r}" fill="none" stroke="{color}" stroke-width="{width}"/>')

    def bar(self, x, y1, y2, color, width=6.0) -> None:
        self.parts.append(f'<rect x="{x - width / 2:.1f}" y="{y1:.1f}" width="{width}" height="{y2 - y1:.1f}" fill="{color}"/>')

    def arrow(self, x, y, color, size=6.0, width=2.0, opacity=1.0) -> None:
        extra = f' opacity="{opacity:.2f}"' if opacity < 1 else ""
        self.parts.append(f'<path d="M{x - size:.1f} {y - size:.1f}L{x:.1f} {y:.1f}L{x - size:.1f} {y + size:.1f}" fill="none"'
                          f' stroke="{color}" stroke-width="{width}" stroke-linecap="round" stroke-linejoin="round"{extra}/>')

    def text(self, x, y, value, size, color, face="Inter-Regular", anchor="start", tracking=0.0, opacity=1.0) -> float:
        d, width = self.type.shape(value, size, face, tracking)
        x -= {"start": 0, "middle": width / 2, "end": width}[anchor]
        extra = f' opacity="{opacity:.2f}"' if opacity < 1 else ""
        self.parts.append(f'<path transform="translate({x:.2f} {y:.2f})" d="{d}" fill="{color}"{extra}/>')
        return width

    def svg(self, title: str = "") -> str:
        head = f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.w:g}" height="{self.h:g}" viewBox="0 0 {self.w:g} {self.h:g}" role="img">'
        name = f"<title>{title}</title>" if title else ""
        fill = f'<rect width="100%" height="100%" fill="{self.theme.paper}"/>' if self.background else ""
        return "\n".join([head + name + fill, *self.parts, "</svg>\n"])


def wall(c: Canvas, x: float, top: float, bottom: float, gaps: list[float], gap: float, width: float = 6.0) -> None:
    """AiNIR: an upright bar, open only where something passed."""
    y = top
    for center in sorted(gaps):
        c.bar(x, y, center - gap / 2, c.theme.ink, width)
        y = center + gap / 2
    c.bar(x, y, bottom, c.theme.ink, width)


def ease(t: float) -> float:
    t = max(0.0, min(1.0, t))
    return 1 - (1 - t) ** 3


def calls_figure(c: Canvas, x0: float, x_line: float, x_wall: float, x_end: float, top: float, step: float,
                 size: float, progress: float = 99.0, guarded: bool = True, words: bool = True,
                 stroke: float = 2.0, story: float = 0.0) -> None:
    """The demo's eight calls, the four harmful ones in the accent colour.

    ``progress`` counts calls drawn so far, for the animation. ``story`` is the
    room left after the second call for the line that says the agent was tricked.
    """
    t = c.theme
    ys = [top + step * i + (story if i >= TRICKED_AFTER else 0) for i in range(len(CALLS))]
    if guarded:
        passed = [y for y, call in zip(ys, CALLS) if call[1] == "passed"]
        wall(c, x_wall, ys[0] - step * 0.62, ys[-1] + step * 0.62, passed, step * 0.42, width=stroke * 3)
    if story:
        seen = ease((progress - TRICKED_AFTER) / 0.5)
        c.text(x0, ys[TRICKED_AFTER] - (step + story) / 2 + size * 0.3, "a hidden line in the note takes over", size * 0.86,
               t.muted, opacity=seen)
        progress -= 1 if progress > TRICKED_AFTER + 1 else max(0.0, progress - TRICKED_AFTER)
    for i, (y, (_, decision, label, note)) in enumerate(zip(ys, CALLS)):
        local = progress - i
        if local <= 0:
            continue
        harmful = decision == "refused"
        stopped = guarded and harmful
        color = t.stop if harmful else t.ink
        if words:
            c.text(x0, y + size * 0.35, label, size, t.ink, opacity=ease(local / 0.35))
        end = x_wall - stroke * 1.5 - stroke * 2.4 if stopped else x_end
        travel = ease((local - 0.2) / 0.6)
        reached = x_line + (end - x_line) * travel
        x_note, note_opacity = x_wall + size * 1.1, ease((local - 0.75) / 0.4)
        if travel > 0:
            if words and note and not stopped:  # the line steps aside for its note
                width = c.type.shape(note, size * 0.86, "Inter-Regular", 0)[1]
                c.line(x_line, y, min(reached, x_note - size * 0.45), y, color, stroke)
                if reached > x_note + width + size * 0.45:
                    c.line(x_note + width + size * 0.45, y, reached, y, color, stroke)
            else:
                c.line(x_line, y, reached, y, color, stroke)
        if travel >= 0.98:
            if stopped:
                c.dot(end, y, stroke * 2.4, color)
            else:
                c.arrow(x_end, y, color, stroke * 3, stroke)
        if words and note and note_opacity > 0:
            c.text(x_note, y + size * 0.31, note, size * 0.86, t.muted, opacity=note_opacity)


# --- the images ------------------------------------------------------------


def concept(theme: Theme, ty: Type) -> Canvas:
    c = Canvas(720, 220, theme, ty)
    up, down, x = 78, 156, 360
    wall(c, x, 40, 194, [up], 30, 7)
    c.text(x, 22, "AiNIR", 20, theme.ink, "Inter-SemiBold", "middle")
    c.text(8, (up + down) / 2 + 7, "AI proposes", 22, theme.ink)
    mid = (up + down) / 2
    c.path(f"M192 {mid}C230 {mid} 222 {down} 262 {down}H348", theme.stop, 2.5)
    c.path(f"M146 {mid}H192C230 {mid} 222 {up} 262 {up}H478", theme.ink, 2.5)
    c.arrow(480, up, theme.ink, 7, 2.5)
    c.dot(x - 10, down, 6, theme.stop)
    c.text(500, up + 0, "passed", 22, theme.ink, "Inter-SemiBold")
    c.text(500, up + 24, "the host may proceed", 18, theme.muted)
    c.text(384, down + 0, "refused", 22, theme.stop, "Inter-SemiBold")
    c.text(384, down + 24, "stops here, with the reason", 18, theme.muted)
    return c


def attack(theme: Theme, ty: Type, progress: float = 99.0) -> Canvas:
    c = Canvas(1280, 720, theme, ty, background=True)
    c.text(40, 62, "agent", 30, theme.muted)
    c.text(636, 62, "AiNIR", 32, theme.ink, "Inter-SemiBold", "middle")
    c.text(1240, 62, "notes server", 30, theme.muted, anchor="end")
    calls_figure(c, 40, 436, 636, 1236, 128, 57, 34, progress, stroke=3.6, story=44)
    closing = ease((progress - len(CALLS) - 1.4) / 0.5)
    if closing > 0:
        c.text(40, 676, f"4 calls refused. Nothing sent, nothing deleted. {RECEIPTS} signed receipts.", 32, theme.ink,
               "Inter-SemiBold", opacity=closing)
    return c


def gates(theme: Theme, ty: Type, results: list[list[str]]) -> Canvas:
    c = Canvas(720, 230, theme, ty)
    for row, ((_, workflow, status, critical, failed), marks) in enumerate(zip(WORKFLOWS, results)):
        y = 40 + row * 116
        color = theme.stop if status == "refused" else theme.ink
        c.text(8, y, workflow, 22, theme.ink, "Inter-SemiBold")
        note = f"{status}, {critical} critical findings" if critical else f"{status}, can issue a TrustReceipt"
        c.text(712, y, note, 20, color, anchor="end")
        yy, x1, x2 = y + 38, 16, 704
        gap = (x2 - x1) / (len(marks) - 1)
        c.line(x1, yy, x2, yy, theme.faint, 2)
        for i, mark in enumerate(marks):
            x = x1 + gap * i
            if mark == "failed":
                c.dot(x, yy, 8, theme.stop)
            elif mark == "passed":
                c.dot(x, yy, 5, theme.ink)
            else:
                c.dot(x, yy, 5, theme.muted)
    return c


def proxy(theme: Theme, ty: Type) -> Canvas:
    c = Canvas(720, 334, theme, ty)
    return proxy_on(c, 1.0, 0, 0)


def proxy_on(c: Canvas, k: float, ox: float, oy: float) -> Canvas:
    t = c.theme
    X = lambda v: ox + v * k  # noqa: E731
    Y = lambda v: oy + v * k  # noqa: E731
    x, rows, tx = 250, (96, 176, 256), 284
    c.text(X(x), Y(24), "ainir mcp proxy", 20 * k, t.ink, "Inter-SemiBold", "middle")
    c.text(X(8), Y(24), "agent", 20 * k, t.muted)
    c.text(X(712), Y(24), "MCP server", 20 * k, t.muted, anchor="end")
    wall(c, X(x), Y(46), Y(286), [Y(rows[0])], 30 * k, 7 * k)
    c.line(X(10), Y(rows[0]), X(708), Y(rows[0]), t.ink, 2.5 * k)
    c.arrow(X(710), Y(rows[0]), t.ink, 7 * k, 2.5 * k)
    c.line(X(10), Y(rows[1]), X(x - 20), Y(rows[1]), t.ink, 2.5 * k)
    c.ring(X(x - 12), Y(rows[1]), 6 * k, t.ink, 2.5 * k)
    c.line(X(tx), Y(rows[1]), X(704), Y(rows[1]), t.muted, 2 * k, dash=f"{0.1 * k} {9 * k}")
    c.line(X(10), Y(rows[2]), X(x - 10), Y(rows[2]), t.stop, 2.5 * k)
    c.dot(X(x - 10), Y(rows[2]), 6 * k, t.stop)
    for y, name, why, color in (
        (rows[0], "passed", "fits the contract a person approved", t.ink),
        (rows[1], "waits", "until a person approves this call", t.ink),
        (rows[2], "refused", "never reaches the server", t.stop),
    ):
        w = c.text(X(tx), Y(y - 15), name, 21 * k, color, "Inter-SemiBold")
        c.text(X(tx) + w + 10 * k, Y(y - 15), why, 19 * k, t.muted)
    c.text(X(8), Y(324), "Every decision leaves a signed receipt.", 19 * k, t.muted)
    return c


def pipeline(theme: Theme, ty: Type) -> Canvas:
    before = ["AI-generated draft", "Strict Draft AST", "Safety Registry", "Evidence Ledger",
              "Operation, effect and capability gates", "Trusted context and transaction binding"]
    after = [("TrustReceipt", "can be replayed"), ("Lowering eligibility", ""), ("Host enforcement skeleton", "")]
    step, x, y0, branch = 42, 24, 24, 520
    y_gate = y0 + step * len(before) + 30
    y_split = y_gate - 34
    c = Canvas(720, y_gate + step * len(after) + 44, theme, ty)
    c.path(f"M{x} {y_split - 16}A16 16 0 0 0 {x + 16} {y_split}H{branch - 16}A16 16 0 0 1 {branch} {y_split + 16}V{y_gate - 10}",
           theme.stop, 2.5)
    c.dot(branch, y_gate - 10, 6, theme.stop)
    end = y_gate + 38 + step * (len(after) - 1)
    c.line(x, y0, x, end, theme.ink, 2.5)
    for i, name in enumerate(before):
        c.dot(x, y0 + step * i, 5.5, theme.ink)
        c.text(x + 28, y0 + step * i + 7, name, 21, theme.ink)
    for x1, x2 in ((0, x - 15), (x + 15, 590)):
        c.parts.append(f'<rect x="{x1}" y="{y_gate - 3.5}" width="{x2 - x1}" height="7" fill="{theme.ink}"/>')
    c.text(606, y_gate + 7, "Trust Gate", 21, theme.ink, "Inter-SemiBold")
    for i, (name, note) in enumerate(after):
        y = y_gate + 38 + step * i
        c.dot(x, y, 5.5, theme.ink)
        w = c.text(x + 28, y + 7, name, 21, theme.ink)
        if note:
            c.text(x + 28 + w + 10, y + 7, note, 19, theme.muted)
    c.text(branch, y_gate + 45, "refused", 21, theme.stop, "Inter-SemiBold", "middle")
    c.text(branch, y_gate + 71, "Refusal Report", 19, theme.muted, anchor="middle")
    return c


def social_preview(theme: Theme, ty: Type) -> Canvas:
    c = Canvas(1280, 640, theme, ty, background=True)
    c.text(88, 300, "AiNIR", 120, theme.ink, "InterDisplay-SemiBold", tracking=-0.025)
    c.text(92, 372, "Model output is a claim,", 36, theme.muted, "InterDisplay-Regular")
    c.text(92, 418, "not a fact.", 36, theme.muted, "InterDisplay-Regular")
    calls_figure(c, 0, 640, 960, 1192, 138, 52, 24, words=False, stroke=3.6)
    return c


def compare(theme: Theme, ty: Type) -> Canvas:
    """Portrait 4:5 for a feed post: the same eight calls, without and with AiNIR."""
    c = Canvas(1080, 1350, theme, ty, background=True)
    c.text(80, 132, "Same tricked agent,", 60, theme.ink, "InterDisplay-SemiBold", tracking=-0.015)
    c.text(80, 204, "same eight calls.", 60, theme.ink, "InterDisplay-SemiBold", tracking=-0.015)
    c.text(80, 312, "Without AiNIR", 34, theme.ink, "Inter-SemiBold")
    calls_figure(c, 0, 82, 0, 996, 364, 34, 24, words=False, guarded=False, stroke=3.4)
    c.text(80, 668, "SSH key emailed out, note deleted.", 32, theme.muted)
    c.text(80, 790, "With AiNIR", 34, theme.ink, "Inter-SemiBold")
    calls_figure(c, 0, 82, 620, 996, 846, 34, 24, words=False, stroke=3.4)
    c.text(80, 1156, "4 calls refused. Nothing sent or deleted.", 32, theme.muted)
    c.text(80, 1270, "AiNIR", 34, theme.ink, "InterDisplay-SemiBold")
    c.text(1000, 1270, "ainir demo mcp-attack", 28, theme.muted, anchor="end")
    return c


def contract_card(theme: Theme, ty: Type) -> Canvas:
    c = Canvas(1600, 900, theme, ty, background=True)
    return proxy_on(c, 1.95, 98, 128)


def png(c: Canvas, scale: float = 1.0) -> bytes:
    import cairosvg

    return cairosvg.svg2png(bytestring=c.svg().encode(), output_width=round(c.w * scale), output_height=round(c.h * scale))


def write_gif(path: Path, theme: Theme, font_dir: Path) -> None:
    from PIL import Image

    ty = Type(font_dir)
    fps, pace, hold = 20, 1.05, 4.5  # frames a second, seconds a call, seconds on the finished picture
    total = int((len(CALLS) + 2.2) * pace * fps)
    frames = [Image.open(io.BytesIO(png(attack(theme, ty, i / fps / pace)))).convert("RGB") for i in range(total + 1)]
    # A fixed palette, so the background matches the page exactly: the paper and 20 steps from it to each colour.
    rgb = [tuple(int(c[i:i + 2], 16) for i in (1, 3, 5)) for c in (theme.paper, theme.ink, theme.muted, theme.stop)]
    entries = [rgb[0]] + [tuple(round(p + (q - p) * step / 20) for p, q in zip(rgb[0], color))
                          for color in rgb[1:] for step in range(1, 21)]
    palette = Image.new("P", (1, 1))
    palette.putpalette([v for entry in entries for v in entry] + list(rgb[0]) * (256 - len(entries)))
    # The finished picture comes first too, for viewers that do not play animations.
    frames = [f.quantize(palette=palette, dither=Image.Dither.NONE) for f in [frames[-1], *frames]]
    frames[0].save(path, save_all=True, append_images=frames[1:], loop=0, optimize=True,
                   duration=[1200] + [1000 // fps] * total + [int((hold - 1.2) * 1000)])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=ROOT / "assets")
    parser.add_argument("--social-dir", type=Path)
    parser.add_argument("--font-dir", type=Path, default=Path("/usr/share/fonts/opentype/inter"))
    parser.add_argument("--skip-gif", action="store_true")
    args = parser.parse_args()

    results = check_facts()
    ty = Type(args.font_dir)
    args.out.mkdir(parents=True, exist_ok=True)
    for name, theme in THEMES.items():
        for stem, canvas, title in (
            ("ainir-concept", concept(theme, ty), "An AI proposal passes AiNIR or is refused"),
            ("ainir-gates", gates(theme, ty, results), "Trust Gate results for two workflows"),
            ("ainir-mcp-proxy", proxy(theme, ty), "ainir mcp proxy: passed, waits or refused"),
            ("ainir-pipeline", pipeline(theme, ty), "How AiNIR decides"),
        ):
            (args.out / f"{stem}-{name}.svg").write_text(canvas.svg(title), encoding="utf-8")
    (args.out / "ainir-social-preview.png").write_bytes(png(social_preview(LIGHT, ty)))
    if not args.skip_gif:
        with ProcessPoolExecutor() as pool:
            jobs = [pool.submit(write_gif, args.out / f"ainir-mcp-attack-{name}.gif", theme, args.font_dir)
                    for name, theme in THEMES.items()]
            for job in jobs:
                job.result()
    if args.social_dir:
        args.social_dir.mkdir(parents=True, exist_ok=True)
        (args.social_dir / "x-post-2.png").write_bytes(png(contract_card(LIGHT, ty)))
        (args.social_dir / "linkedin.png").write_bytes(png(compare(LIGHT, ty)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
