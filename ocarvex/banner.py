from __future__ import annotations

from .colour_design_system import C, color
from .identity_constants import VERSION

# ═══════════════════════════════════════════════════════════════
# BANNER
# ═══════════════════════════════════════════════════════════════


def banner():
    print(color(r"""
  ██████╗  ██████╗ █████╗ ██████╗ ██╗   ██╗███████╗
 ██╔═══██╗██╔════╝██╔══██╗██╔══██╗██║   ██║██╔════╝
 ██║   ██║██║     ███████║██████╔╝██║   ██║█████╗
 ██║   ██║██║     ██╔══██║██╔══██╗╚██╗ ██╔╝██╔══╝
 ╚██████╔╝╚██████╗██║  ██║██║  ██║ ╚████╔╝ ███████╗
  ╚═════╝  ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝  ╚═══╝  ╚══════╝
""", C.CYAN))
    print(color(f"   OCarveX — Binary File Carver & Forensic Extractor  v{VERSION}", C.MAGENTA))
    print(color("        Carve · Extract · Reconstruct · Analyze · Report", C.WHITE))
    print()
    print(color("  Developer : ", C.DIM + C.WHITE) + color("khaled.s.haddad", C.CYAN) +
          color("   |   Website : ", C.DIM + C.WHITE) + color("owlsec.org", C.CYAN))
    print(color("─" * 62, C.CYAN))
    print()
