"""Generate DARK AC application icons (PNG + ICO) without external libraries.

Usage: python scripts/make_icons.py
Writes src-tauri/icons/{32x32.png,128x128.png,128x128@2x.png,icon.png,icon.ico}
"""
import math
import os
import struct
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "src-tauri", "icons")


def clamp(v, lo=0.0, hi=1.0):
    return max(lo, min(hi, v))


def mix(a, b, t):
    return tuple(a[i] + (b[i] - a[i]) * t for i in range(3))


def rounded_rect_sdf(x, y, half, radius):
    qx = abs(x) - (half - radius)
    qy = abs(y) - (half - radius)
    return math.hypot(max(qx, 0.0), max(qy, 0.0)) + min(max(qx, qy), 0.0) - radius


def shade(x, y):
    """x, y in [-1, 1]. Returns (r, g, b, a) in 0..255."""
    # Rounded square background with a vertical graphite gradient.
    d_box = rounded_rect_sdf(x, y, 0.94, 0.26)
    if d_box > 0.02:
        return (0, 0, 0, 0)
    t = clamp((y + 1.0) / 2.0)
    top = (30, 30, 38)
    bottom = (9, 9, 13)
    col = mix(top, bottom, t)
    # Soft top-left highlight.
    hl = clamp(1.0 - math.hypot(x + 0.45, y + 0.55) / 0.9)
    col = mix(col, (58, 58, 70), hl * 0.35)
    # Thin silver ring.
    r = math.hypot(x, y)
    ring = abs(r - 0.60)
    if ring < 0.035:
        k = 1.0 - ring / 0.035
        col = mix(col, (214, 216, 224), k * 0.85)
    # Inner shield / diamond outline.
    dia = abs(x) + abs(y)
    if abs(dia - 0.36) < 0.045 and r < 0.60:
        k = 1.0 - abs(dia - 0.36) / 0.045
        col = mix(col, (236, 238, 245), k * 0.9)
    # Small crimson core dot with a restrained glow.
    core = math.hypot(x, y)
    if core < 0.085:
        col = mix((246, 247, 250), (240, 62, 74), clamp(core / 0.085))
    elif core < 0.20:
        col = mix(col, (140, 26, 34), (1.0 - (core - 0.085) / 0.115) * 0.45)
    # Border edge.
    if d_box > -0.02:
        col = mix(col, (70, 70, 84), clamp((d_box + 0.02) / 0.04))
    a = clamp(0.5 - d_box / 0.03) * 255.0
    return (int(clamp(col[0] / 255.0) * 255), int(clamp(col[1] / 255.0) * 255), int(clamp(col[2] / 255.0) * 255), int(a))


def render(size):
    ss = 3
    rows = []
    for py in range(size):
        row = bytearray()
        for px in range(size):
            r = g = b = a = 0.0
            for sy in range(ss):
                for sx in range(ss):
                    x = ((px + (sx + 0.5) / ss) / size) * 2.0 - 1.0
                    y = ((py + (sy + 0.5) / ss) / size) * 2.0 - 1.0
                    cr, cg, cb, ca = shade(x, y)
                    w = ca / 255.0
                    r += cr * w
                    g += cg * w
                    b += cb * w
                    a += w
            n = ss * ss
            if a > 0:
                row += bytes((int(r / a), int(g / a), int(b / a), int(a / n * 255.0)))
            else:
                row += b"\x00\x00\x00\x00"
        rows.append(b"\x00" + bytes(row))
    return rows


def png_bytes(size):
    rows = render(size)

    def chunk(tag, data):
        c = struct.pack(">I", len(data)) + tag + data
        return c + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    raw = b"".join(rows)
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")


def ico_bytes(png_256):
    # ICO with a single PNG-compressed 256x256 image.
    header = struct.pack("<HHH", 0, 1, 1)
    entry = struct.pack("<BBBBHHII", 0, 0, 0, 0, 1, 32, len(png_256), 6 + 16)
    return header + entry + png_256


def main():
    os.makedirs(OUT, exist_ok=True)
    targets = {"32x32.png": 32, "128x128.png": 128, "128x128@2x.png": 256, "icon.png": 512}
    cache = {}
    for name, size in targets.items():
        if size not in cache:
            cache[size] = png_bytes(size)
        with open(os.path.join(OUT, name), "wb") as f:
            f.write(cache[size])
        print("wrote", name, size)
    if 256 not in cache:
        cache[256] = png_bytes(256)
    with open(os.path.join(OUT, "icon.ico"), "wb") as f:
        f.write(ico_bytes(cache[256]))
    print("wrote icon.ico")


if __name__ == "__main__":
    main()
