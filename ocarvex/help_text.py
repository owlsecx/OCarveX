from __future__ import annotations

from .carving_rules import CARVING_RULES
from .colour_design_system import C, color
from .identity_constants import VERSION

# ═══════════════════════════════════════════════════════════════
# HELP
# ═══════════════════════════════════════════════════════════════


def show_help():
    print()
    print(color("╔" + "═" * 60 + "╗", C.CYAN))
    print(color("║", C.CYAN) +
          color(f"        OCarveX v{VERSION} — Help & Usage".ljust(60), C.BOLD + C.WHITE) +
          color("║", C.CYAN))
    print(color("╠" + "═" * 60 + "╣", C.CYAN))
    sections = [
        ("DESCRIPTION", [
            "File carving: extract embedded files from binary",
            "streams using magic signatures and their structure.",
        ]),
        ("MODES", [
            "[1] Carve File       — extract all embedded files",
            "[2] Forensic Scan    — full binary analysis report",
            "[3] Hex Inspector    — view file in hex + ASCII",
            "[4] String Extractor — ASCII/UTF-8/UTF-16LE strings",
            "[5] IOC Hunter       — URLs/IPs/emails/domains/paths",
            "[6] Batch Carve      — carve + extract a whole folder",
            "[7] Last Report      — view last operation report",
            "[8] Settings         — carving rules & output",
        ]),
        ("CARVING TARGETS", [
            "JPEG · PNG · GIF · PDF · ZIP · RAR · GZIP · ELF",
            "PE/EXE · MP3 · RIFF · MKV · Java · RTF · OLE",
            f"SQLite · BMP · TIFF · PSD — {len(CARVING_RULES)} file types",
            "The structure of every format is followed to its end;",
            "each file is marked complete or cut",
        ]),
        ("ENTROPY GUIDE", [
            color("< 4.0   ", C.GREEN)  + "Plain text / structured",
            color("4.0–6.5 ", C.YELLOW) + "Compressed or binary data",
            color("6.5–7.5 ", C.ORANGE) + "Likely packed/compressed",
            color("> 7.5   ", C.RED)    + "Likely encrypted — ALERT",
        ]),
        ("OUTPUT FILES", [
            "ocarvex_results/carved/<file>_<ts>/  — extracted files",
            "  + SHA256SUMS  (verify: sha256sum -c SHA256SUMS)",
            "ocarvex_<n>_<ts>.json — full forensic report",
            "ocarvex_<n>_<ts>.txt  — human-readable report",
        ]),
        ("KEYS & OPTIONS", [
            "Ctrl+C during an operation aborts back to the menu",
            "CLI: -o DIR (output dir)  --no-color  -V (version)",
        ]),
    ]
    import re as _re
    for title, lines in sections:
        hline = "  ┌─ " + title
        pad   = 60 - len(hline)
        print(color("║", C.CYAN) + color(hline, C.YELLOW) +
              " " * max(pad, 0) + color("║", C.CYAN))
        for line in lines:
            raw  = _re.sub(r'\033\[[0-9;]*m', '', line)
            rp   = "  │  " + raw
            pad2 = 60 - len(rp)
            print(color("║", C.CYAN) + "  │  " + line +
                  " " * max(pad2, 0) + color("║", C.CYAN))
        print(color("║", C.CYAN) + " " * 60 + color("║", C.CYAN))
    print(color("╚" + "═" * 60 + "╝", C.CYAN))
    print()
