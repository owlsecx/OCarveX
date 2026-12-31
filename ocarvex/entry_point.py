from __future__ import annotations

from .interrupt import single_interrupt
import argparse
import sys

from .colour_design_system import C, color, set_no_color
from .config import _CFG
from .helpers import clean_path
from .identity_constants import VERSION
from .main_menu import main_menu

# ═══════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════


def main() -> None:
    ap = argparse.ArgumentParser(
        prog="OCarveX",
        description=f"OCarveX v{VERSION} — Binary File Carver & Forensic Extractor "
                    "(khaled.s.haddad / owlsec.org)")
    ap.add_argument("-V", "--version", action="version", version=f"OCarveX {VERSION}")
    ap.add_argument("-o", "--output-dir", metavar="DIR",
                    help=f"Output directory (default: ./{_CFG.output_dir})")
    ap.add_argument("--no-color", action="store_true", help="Disable ANSI colours")
    args = ap.parse_args()
    if args.no_color:
        set_no_color(True)
    if args.output_dir:
        _CFG.output_dir = clean_path(args.output_dir)
    single_interrupt()
    try:
        main_menu()
    except KeyboardInterrupt:
        print(color("\n\n  [✔] Terminated — owlsec.org  🦉\n", C.YELLOW))
    except SystemExit:
        pass
    except Exception as e:
        print(color(f"\n  [✘] Fatal: {e}", C.RED))
        sys.exit(1)
