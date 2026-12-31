from __future__ import annotations

from itertools import islice
from typing import Dict, Iterator, List, Optional, Tuple
import mmap
import os

from .carved_file import CarvedFile, _RIFF_FORMS
from .carving_rules import CARVING_RULES, KINDS, CarvingRule
from .colour_design_system import C, color
from .config import OCarveConfig
from .extent import find_files
from .helpers import fmt_size, warn
from .report_save import save_carved_file, write_manifest

# ═══════════════════════════════════════════════════════════════
# CORE ENGINE — FILE CARVER
# ═══════════════════════════════════════════════════════════════


def rule_files(data, rule: CarvingRule) -> Iterator[Tuple[int, int, bool, Optional[str]]]:
    """(offset, size, complete, extension) of the real files that match one rule."""
    for off, size, whole in find_files(data, rule.header, KINDS[rule.name], rule.max_size):
        ext = None
        if rule.name == "RIFF (WAV/AVI)":
            form = bytes(data[off+8:off+12])
            if form not in _RIFF_FORMS or form == b"WEBP":
                continue
            ext = _RIFF_FORMS[form]
        yield off, size, whole, ext

def carve_file(path: str, cfg: OCarveConfig, progress_cb=None,
               out_dir: Optional[str] = None) -> List[CarvedFile]:
    """
    Main carving engine. The target is memory-mapped read-only (evidence is
    never modified, files larger than RAM work), the files of every rule are
    located and measured first, then written in offset order (one rule per
    offset, first matching rule wins). When out_dir is given, each carved
    file is written immediately and a SHA256SUMS manifest is produced.
    """
    size = os.path.getsize(path)
    carved: List[CarvedFile] = []
    if size == 0:
        return carved
    counts: Dict[str, int] = {}
    capped: Dict[str, int] = {}
    min_size = max(1, cfg.min_carved_size)

    with open(path, "rb") as f, \
         mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        total = len(data)

        # Pass 1 — locate the files; the structure of the format proves each one
        cand: Dict[int, List[Tuple[int, int, bool, Optional[str]]]] = {}
        for ri, rule in enumerate(CARVING_RULES):
            for off, length, whole, ext in islice(rule_files(data, rule), cfg.max_carve_per_type + 1):
                cand.setdefault(off, []).append((ri, length, whole, ext))
            if progress_cb:
                progress_cb((ri + 1) / len(CARVING_RULES) * 100, total * (ri + 1) // len(CARVING_RULES), total)

        # Pass 2 — carve in offset order
        for offset in sorted(cand):
            for ri, length, whole, ext in cand[offset]:
                rule = CARVING_RULES[ri]
                cnt  = counts.get(rule.name, 0)
                if cnt >= cfg.max_carve_per_type:
                    capped[rule.name] = capped.get(rule.name, 0) + 1
                    continue
                end = offset + length
                if length < min_size:
                    continue
                chunk = data[offset:end]
                c_obj = CarvedFile(rule, offset, chunk, ext, whole)
                counts[rule.name] = cnt + 1
                if out_dir:
                    c_obj.path = save_carved_file(c_obj, chunk, out_dir,
                                                  len(carved) + 1)
                carved.append(c_obj)
                del chunk
                print(f"\r  {color('[CARVE]', C.GREEN)}  "
                      f"{color(rule.name[:28].ljust(30), C.WHITE)}"
                      f"  @ {color(hex(offset), C.CYAN)}"
                      f"  size={color(fmt_size(c_obj.size), C.YELLOW)}"
                      "         ", end="", flush=True)
                break
        if progress_cb:
            progress_cb(100.0, total, total)

    print()  # newline after \r progress
    if capped:
        warn(f"Limit of {cfg.max_carve_per_type} per type reached for: {', '.join(capped)} — raise it in Settings")
    if out_dir and carved:
        write_manifest(carved, out_dir)
    return carved
