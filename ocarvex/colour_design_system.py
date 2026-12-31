from __future__ import annotations

import os

# ═══════════════════════════════════════════════════════════════
# COLORS
# ═══════════════════════════════════════════════════════════════


class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
    MAGENTA = "\033[95m"
    BLUE    = "\033[94m"
    DIM     = "\033[2m"
    ORANGE  = "\033[38;5;208m"

NO_COLOR = bool(os.environ.get("NO_COLOR"))


def set_no_color(value: bool) -> None:
    global NO_COLOR
    NO_COLOR = bool(value)


def color(text, clr):
    return str(text) if NO_COLOR else clr + str(text) + C.RESET


class OperationAborted(Exception):
    """Raised to unwind a module back to the main menu."""
