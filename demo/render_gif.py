#!/usr/bin/env python3
"""Render a compact, dark-theme animated GIF from actual demo terminal output."""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

REPO_ROOT = Path(__file__).resolve().parent.parent
RECORDING = REPO_ROOT / "demo" / "terminal-recording.txt"
OUTPUT_GIF = REPO_ROOT / "docs" / "assets" / "demo.gif"

FONT_PATH = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
FONT_BOLD_PATH = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"

BG = (17, 24, 39)         # #111827
CHROME = (31, 41, 55)     # #1f2937
FG = (229, 231, 235)      # #e5e7eb
DIM = (156, 163, 175)     # #9ca3af
GREEN = (52, 211, 153)    # #34d399
RED = (248, 113, 113)     # #f87171
YELLOW = (251, 191, 36)   # #fbbf24
CYAN = (34, 211, 238)     # #22d3ee

WIDTH = 960
PADDING = 18
TITLEBAR_H = 34
LINE_H = 18
FONT_SIZE = 13


def _color_for(line: str) -> tuple[int, int, int]:
    if line.startswith("$ ") or line.startswith("==="):
        return CYAN
    if "HIGH" in line or "exit code: 1" in line:
        return RED
    if "MEDIUM" in line:
        return YELLOW
    if "passed" in line.lower() or "exit code: 0" in line:
        return GREEN
    if line.startswith("  ") and ("before:" in line or "after:" in line or "fix:" in line):
        return DIM
    return FG


def _render_frame(
    lines: list[str],
    font: ImageFont.FreeTypeFont,
    bold: ImageFont.FreeTypeFont,
    height: int,
) -> Image.Image:
    img = Image.new("RGB", (WIDTH, height), BG)
    draw = ImageDraw.Draw(img)

    # Window titlebar
    draw.rectangle([0, 0, WIDTH, TITLEBAR_H], fill=CHROME)
    for idx, dot_color in enumerate(((248, 113, 113), (251, 191, 36), (52, 211, 153))):
        cx = 16 + idx * 20
        draw.ellipse([cx - 5, 12, cx + 5, 22], fill=dot_color)
    draw.text((88, 9), "testtrust — demo (real CLI output)", fill=DIM, font=bold)

    y = TITLEBAR_H + PADDING
    for raw in lines:
        text = raw[:116]
        color = _color_for(text)
        active_font = bold if text.startswith(("===", "$ ", "Summary:")) else font
        draw.text((PADDING, y), text, fill=color, font=active_font)
        y += LINE_H
    return img


def main() -> None:
    raw_lines = RECORDING.read_text(encoding="utf-8").splitlines()
    # Always include the summary + exit code lines even if table wraps
    filtered = [
        line
        for line in raw_lines
        if line.strip() != ""
        and not line.startswith("│          │            │       │                          │")
        and "fix:" not in line
    ]
    header_cmd = "$ bash demo/run_demo.sh"
    max_lines = min(len(filtered) + 1, 36)
    height = TITLEBAR_H + PADDING * 2 + max_lines * LINE_H

    font = ImageFont.truetype(FONT_PATH, FONT_SIZE)
    bold = ImageFont.truetype(FONT_BOLD_PATH, FONT_SIZE)

    scenes: list[tuple[list[str], int]] = []
    scenes.append(([header_cmd], 900))

    # Show pytest baseline & false-green first, then progressively reveal findings + summary
    if len(filtered) > max_lines - 1:
        trimmed = [*filtered[: max_lines - 4], filtered[-3], filtered[-2], filtered[-1]]
    else:
        trimmed = filtered
    if len(trimmed) > 5:
        scenes.append(([header_cmd, *trimmed[:5]], 1400))
    step = 6
    start_idx = 11 if len(trimmed) > 11 else step
    for end in range(start_idx, len(trimmed) + step, step):
        actual_end = min(end, len(trimmed))
        chunk = [header_cmd, *trimmed[:actual_end]]
        duration = 750 if actual_end < len(trimmed) else 3800
        scenes.append((chunk, duration))
        if actual_end == len(trimmed):
            break

    frames = [_render_frame(lines, font, bold, height) for lines, _ in scenes]
    durations = [dur for _, dur in scenes]

    # Quantize to compact palette to keep GIF lightweight (Pillow 9+ compatible)
    method = getattr(Image, "MEDIANCUT", 0)
    palette_frames = [f.quantize(colors=64, method=method) for f in frames]

    OUTPUT_GIF.parent.mkdir(parents=True, exist_ok=True)
    palette_frames[0].save(
        OUTPUT_GIF,
        save_all=True,
        append_images=palette_frames[1:],
        duration=durations,
        loop=0,
        optimize=True,
    )
    print(f"Wrote {OUTPUT_GIF} ({OUTPUT_GIF.stat().st_size} bytes, {len(palette_frames)} frames)")


if __name__ == "__main__":
    main()
