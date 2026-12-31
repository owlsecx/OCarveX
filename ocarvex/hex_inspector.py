from __future__ import annotations

import os

from .colour_design_system import C, color

# ═══════════════════════════════════════════════════════════════
# HEX INSPECTOR
# ═══════════════════════════════════════════════════════════════


def unique_dir(path: str) -> str:
    """Create and return a directory that did not exist before."""
    cand, n = path, 1
    while True:
        try:
            os.makedirs(cand); return cand
        except FileExistsError:
            n += 1; cand = f"{path}_{n}"

def hex_dump(data: bytes, offset: int = 0,
             width: int = 16, rows: int = 32) -> str:
    lines = []
    for r in range(rows):
        row_off = r * width
        if row_off >= len(data):
            break
        chunk = data[row_off:row_off + width]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        hex_pad  = hex_part.ljust(width * 3 - 1)
        asc_part = "".join(chr(b) if 0x20 <= b < 0x7f else "." for b in chunk)
        lines.append(
            color(f"  {offset + row_off:08x}", C.DIM) + "  " +
            color(hex_pad, C.CYAN) + "  " +
            color(f"|{asc_part}|", C.GREEN))
    return "\n".join(lines)
