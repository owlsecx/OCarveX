from __future__ import annotations

from datetime import datetime
import os
import re

from .colour_design_system import C, color

# ═══════════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════════


def clear():
    os.system("cls" if os.name == "nt" else "clear")

def _input(prompt: str) -> str:
    try:
        return input(prompt)
    except EOFError:                      # stdin closed (pipe / terminal gone)
        print(); raise SystemExit(0)

def pause():
    _input(color("\n  [↩] Press Enter to continue...", C.YELLOW))

def clean_path(p: str) -> str:
    """Normalise typed / drag-and-dropped paths (quotes, ~, $VARS)."""
    p = (p or "").strip()
    if len(p) >= 2 and p[0] == p[-1] and p[0] in "'\"":
        p = p[1:-1]
    return os.path.abspath(os.path.expandvars(os.path.expanduser(p))) if p else ""

def safe_name(s: str, limit: int = 60) -> str:
    """Filesystem-safe component (no '/', no control chars)."""
    return (re.sub(r"[^\w.\-]+", "_", s).strip("._") or "file")[:limit]

def print_header(title: str):
    print()
    print(color("─" * 62, C.CYAN))
    print(color("  " + title, C.BOLD + C.CYAN))
    print(color("─" * 62, C.CYAN))

def section(title: str):
    print()
    print(color("  ┌─ " + title, C.YELLOW + C.BOLD))

def row(key: str, val, width: int = 24, val_color=None):
    vc  = val_color or C.WHITE
    pad = width - len(str(key))
    print("  " + color("│", C.YELLOW) + "  " +
          color(str(key) + ":" + " " * max(pad, 1), C.CYAN) +
          color(str(val), vc))

def ok(msg: str):
    print("  " + color("[✔]", C.GREEN) + "  " + color(msg, C.WHITE))

def err(msg: str):
    print("  " + color("[✘]", C.RED) + "  " + color(msg, C.RED))

def warn(msg: str):
    print("  " + color("[!]", C.ORANGE) + "  " + color(msg, C.YELLOW))

def nfo(msg: str):
    print("  " + color("[*]", C.CYAN) + "  " + color(msg, C.DIM + C.WHITE))

def alert(msg: str):
    print("  " + color("[ALERT]", C.RED + C.BOLD) + "  " +
          color(msg, C.ORANGE + C.BOLD))

def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def ts_compact() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")

def fmt_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"

def _prompt(label: str, default: str = "") -> str:
    hint = f" [{default}]" if default else ""
    val  = _input(color("  [»] ", C.YELLOW) +
                 color(f"{label}{hint}: ", C.WHITE)).strip()
    return val if val else default

def _prompt_int(label: str, default: int,
                lo: int = 1, hi: int = 999999) -> int:
    raw = _prompt(label, str(default))
    try:
        return max(lo, min(hi, int(raw)))
    except ValueError:
        return default

def _prompt_path(label: str) -> str:
    return clean_path(_prompt(label))

def _prompt_bool(label: str, default: bool = False) -> bool:
    d   = "Y/n" if default else "y/N"
    raw = _input(color("  [»] ", C.YELLOW) +
                color(f"{label} [{d}]: ", C.WHITE)).strip().lower()
    if not raw: return default
    return raw in ("y", "yes", "1", "true")
