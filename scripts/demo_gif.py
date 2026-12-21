"""Render docs/demo.gif by running the real allowmap on a small project.

Usage:  pip install pillow && python scripts/demo_gif.py

Needs network access to pypi.org and registry.npmjs.org, Node 18+ and, on Linux, strace
(to catch the Node fetch() call that ignores the proxy settings).
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
DEMO = [
    "allowmap run --label install -- pip download -q --no-cache-dir --no-deps -d deps requests",
    "allowmap run --label test -- node check-latest.mjs",
    "allowmap export claude",
]
FILES = {
    "check-latest.mjs": (
        "const r = await fetch('https://registry.npmjs.org/left-pad/latest');\n"
        "console.log('left-pad', (await r.json()).version);\n"
    ),
}

WIDTH, HEIGHT = 1100, 560
MARGIN, LINE, SIZE = 22, 23, 16
BG, FG, PROMPT, GREY = (24, 26, 33), (230, 232, 238), (126, 211, 133), (140, 146, 160)
RED, YELLOW, GREEN, BLUE = (240, 113, 120), (229, 192, 123), (126, 211, 133), (130, 170, 255)
FONTS = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/Library/Fonts/Menlo.ttc",
    "C:/Windows/Fonts/consola.ttf",
]


def font() -> ImageFont.FreeTypeFont:
    for path in FONTS:
        if Path(path).exists():
            return ImageFont.truetype(path, SIZE)
    return ImageFont.load_default()


def run(project: Path, command: str) -> list[str]:
    args = command.split()
    args = [sys.executable, "-m", "allowmap", *args[1:]]
    if "pip" in args:
        i = args.index("pip")
        args[i : i + 1] = [sys.executable, "-m", "pip"]
    env = {**os.environ, "NO_COLOR": "1", "PYTHONPATH": str(ROOT / "src"), "PIP_DISABLE_PIP_VERSION_CHECK": "1"}
    out = subprocess.run(args, cwd=project, capture_output=True, text=True, env=env, encoding="utf-8")
    lines = (out.stdout + out.stderr).splitlines()
    return [line for line in lines if line.strip() and "saved to" not in line]


def color(line: str) -> tuple[int, int, int]:
    s = line.strip()
    if "⚠" in s:
        return YELLOW
    if s.startswith("allowmap:"):
        return BLUE
    if s.startswith(("Programs", "even for")):
        return GREY
    if s.startswith('"') or s.startswith(("{", "}", "]")):
        return GREEN if s.startswith('"') and "." in s else FG
    return FG


def frame(lines, fnt, cursor: bool) -> Image.Image:
    img = Image.new("RGB", (WIDTH, HEIGHT), BG)
    draw = ImageDraw.Draw(img)
    for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        draw.ellipse((MARGIN + i * 22, 12, MARGIN + i * 22 + 12, 24), fill=c)
    visible = lines[-((HEIGHT - 50) // LINE) :]
    y = 44
    for text, col in visible:
        if text.startswith("$ "):
            draw.text((MARGIN, y), "$", font=fnt, fill=PROMPT)
            draw.text((MARGIN + 20, y), text[2:], font=fnt, fill=FG)
        else:
            draw.text((MARGIN, y), text, font=fnt, fill=col)
        y += LINE
    if cursor and visible:
        last = visible[-1][0]
        x = MARGIN + (fnt.getlength(last[2:]) + 20 if last.startswith("$ ") else 0)
        draw.rectangle((x + 2, y - LINE + 3, x + 11, y - 3), fill=GREY)
    return img


def main(commands: list[str]) -> None:
    fnt = font()
    frames, durations, screen = [], [], []

    def add(cursor: bool, ms: int) -> None:
        frames.append(frame(screen, fnt, cursor))
        durations.append(ms)

    with tempfile.TemporaryDirectory() as tmp:
        project = Path(tmp) / "app"
        project.mkdir()
        for rel, text in FILES.items():
            (project / rel).write_text(text, encoding="utf-8")
        for n, command in enumerate(commands):
            output = run(project, command)
            screen.append(("$ ", FG))
            add(True, 400)
            for i in range(2, len(command) + 1, 3):
                screen[-1] = ("$ " + command[:i], FG)
                add(True, 40)
            screen[-1] = ("$ " + command, FG)
            add(True, 400)
            for line in output:
                screen.append((line, color(line)))
                add(False, 60)
            add(False, 3600 if n == len(commands) - 1 else 2600)
            screen.append(("", FG))
            if n == 1:
                screen.clear()
    screen.append(("$ ", FG))
    add(True, 1200)
    target = ROOT / "docs" / "demo.gif"
    pal = [f.quantize(colors=32, method=Image.Quantize.MEDIANCUT) for f in frames]
    pal[0].save(target, save_all=True, append_images=pal[1:], duration=durations, loop=0, optimize=True)
    print(f"{target} ({target.stat().st_size // 1024} KB, {len(frames)} frames)")


if __name__ == "__main__":
    main(sys.argv[1:] or DEMO)
