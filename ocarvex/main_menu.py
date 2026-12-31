from __future__ import annotations

import sys

from .banner import banner
from .carving_rules import CARVING_RULES
from .colour_design_system import C, color
from .help_text import show_help
from .helpers import _input, clear, err, now_str, pause, warn
from .interactive_modules import module_batch_carve, module_carve_file, module_forensic_scan, module_hex_inspector, module_ioc_hunter, module_last_report, module_settings, module_string_extractor

# ═══════════════════════════════════════════════════════════════
# MAIN MENU
# ═══════════════════════════════════════════════════════════════


def main_menu():
    while True:
        clear()
        banner()
        print(color("  " + now_str(), C.DIM))
        print()

        items = [
            ("1", "Carve File        ", f"Extract embedded files ({len(CARVING_RULES)} types)", C.GREEN),
            ("2", "Forensic Scan     ", "Full binary analysis — sigs, entropy, IOC",  C.CYAN),
            ("3", "Hex Inspector     ", "View file in hex + ASCII at any offset",      C.YELLOW),
            ("4", "String Extractor  ", "ASCII + UTF-8 + UTF-16LE string extraction",  C.MAGENTA),
            ("5", "IOC Hunter        ", "Extract URLs · IPs · emails · domains",       C.ORANGE),
            ("6", "Batch Carve       ", "Carve all files in a folder",                 C.BLUE),
            ("7", "Last Report       ", "View last operation results",                  C.DIM + C.WHITE),
            ("8", "Settings          ", "Carving rules, entropy, output dir",           C.DIM + C.WHITE),
        ]
        for num, name, desc, clr in items:
            print("  " + color(f"[{num}]", clr) + "  " +
                  color(name, C.WHITE) + " " +
                  color("─ " + desc, C.DIM))
        print()
        print(color("  [H]", C.YELLOW) + color("  Help           ", C.WHITE) +
              color("─ Carving rules, entropy guide, output", C.DIM))
        print(color("  [0]", C.RED)    + color("  Exit", C.WHITE))
        print()
        print(color("─" * 62, C.CYAN))

        choice = _input(color("\n  [»] Select option: ", C.YELLOW)).strip().upper()

        if choice == "0":
            print(color("\n  [✔] Goodbye — owlsec.org  🦉\n", C.GREEN)); sys.exit(0)
        if choice == "H":
            clear(); banner(); show_help(); pause(); continue
        fn = MODULES.get(choice)
        if fn is None:
            err("Invalid option."); pause(); continue
        try:
            fn()
        except KeyboardInterrupt:
            print(); warn("Operation aborted (Ctrl+C) — back to menu.")
        except OSError as e:
            print(); err(f"I/O error: {e}")
        pause()

MODULES = {
    "1": lambda: module_carve_file(),
    "2": lambda: module_forensic_scan(),
    "3": lambda: module_hex_inspector(),
    "4": lambda: module_string_extractor(),
    "5": lambda: module_ioc_hunter(),
    "6": lambda: module_batch_carve(),
    "7": lambda: module_last_report(),
    "8": lambda: module_settings(),
}
