import os
import shutil
import sys
import time
from pathlib import Path

from PIL import Image, ImageSequence

BG = (11, 9, 9)
RAMP = " .:-=+*#%@"


def enable_vt():
    if os.name != "nt":
        return
    try:
        import ctypes

        kernel = ctypes.windll.kernel32
        handle = kernel.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if kernel.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel.SetConsoleMode(handle, mode.value | 4)
    except Exception:
        pass


def cover_box(size, aspect):
    image_w, image_h = size
    current = image_w / image_h
    if current > aspect:
        new_w = max(1, round(image_h * aspect))
        left = (image_w - new_w) // 2
        return (left, 0, left + new_w, image_h)
    new_h = max(1, round(image_w / aspect))
    top = (image_h - new_h) // 2
    return (0, top, image_w, top + new_h)


def encode_ascii(image, cols, rows):
    resized = image.resize((cols, rows), Image.Resampling.LANCZOS)
    pixels = resized.load()
    levels = len(RAMP) - 1
    parts = ["\x1b[H\x1b[48;2;11;9;9m"]
    last = None
    escapes = {}
    for y in range(rows):
        if y:
            parts.append(f"\x1b[{y + 1};1H")
        for x in range(cols):
            r, g, b = pixels[x, y]
            lum = (0.2126 * r + 0.7152 * g + 0.0722 * b) / 255.0
            index = int((lum ** 0.72) * levels + 0.5) if lum > 0.015 else 0
            if index <= 0:
                parts.append(" ")
                continue
            key = (r, g, b)
            if key != last:
                sequence = escapes.get(key)
                if sequence is None:
                    sequence = f"\x1b[38;2;{r};{g};{b}m"
                    escapes[key] = sequence
                parts.append(sequence)
                last = key
            parts.append(RAMP[index])
    parts.append("\x1b[0m")
    return "".join(parts)


def render_frames(path, cols, rows):
    gif = Image.open(path)
    box = cover_box(gif.size, (cols * 0.5) / rows)
    frames = []
    delays = []
    for frame in ImageSequence.Iterator(gif):
        duration_ms = frame.info.get("duration") or 30
        duration = float(duration_ms) / 1000.0
        rgba = frame.convert("RGBA")
        background = Image.new("RGBA", rgba.size, (*BG, 255))
        flat = Image.alpha_composite(background, rgba).convert("RGB").crop(box)
        frames.append(encode_ascii(flat, cols, rows).encode("utf-8"))
        delays.append(duration if duration > 0 else 0.03)
    return frames, delays


def main():
    gif_path = Path(__file__).resolve().parent / "assets" / "cat_background.gif"
    if not gif_path.is_file():
        raise SystemExit(f"gif not found: {gif_path}")
    enable_vt()
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace", newline="")
    except Exception:
        pass
    terminal = shutil.get_terminal_size((100, 36))
    cols = max(1, terminal.columns)
    rows = max(1, terminal.lines)
    frames, delays = render_frames(gif_path, cols, rows)
    for _ in range(3):
        terminal = shutil.get_terminal_size((cols, rows))
        if terminal.columns == cols and terminal.lines == rows:
            break
        cols = max(1, terminal.columns)
        rows = max(1, terminal.lines)
        frames, delays = render_frames(gif_path, cols, rows)

    enter = b"\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H"
    exit_bytes = b"\x1b[0m\x1b[?25h\x1b[?1049l\n"
    out = sys.stdout.buffer
    out.write(enter)
    out.flush()
    try:
        while True:
            start = time.perf_counter()
            elapsed = 0.0
            resized = False
            for frame, delay in zip(frames, delays):
                terminal = shutil.get_terminal_size((cols, rows))
                if terminal.columns != cols or terminal.lines != rows:
                    cols = max(1, terminal.columns)
                    rows = max(1, terminal.lines)
                    frames, delays = render_frames(gif_path, cols, rows)
                    out.write(b"\x1b[2J\x1b[H")
                    out.flush()
                    resized = True
                    break
                target = start + elapsed
                now = time.perf_counter()
                if target > now:
                    time.sleep(target - now)
                out.write(frame)
                out.flush()
                elapsed += delay
            if resized:
                continue
    except KeyboardInterrupt:
        pass
    finally:
        out.write(exit_bytes)
        out.flush()


if __name__ == "__main__":
    main()
