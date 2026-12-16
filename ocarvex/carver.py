from __future__ import annotations

from typing import Dict, List, Optional, Tuple
import mmap
import os
import struct
import zlib

from .carved_file import CarvedFile, _RIFF_FORMS
from .carving_rules import CARVING_RULES, CarvingRule
from .colour_design_system import C, color
from .config import OCarveConfig
from .entropy_hash import shannon_entropy
from .helpers import fmt_size
from .report_save import save_carved_file, write_manifest

# ═══════════════════════════════════════════════════════════════
# CORE ENGINE — FILE CARVER
# ═══════════════════════════════════════════════════════════════


def _rule_accepts(data, off: int, rule: CarvingRule) -> Tuple[bool, Optional[str]]:
    """Cheap structural checks that kill common false positives."""
    try:
        if rule.name == "WebP":
            return data[off+8:off+12] == b"WEBP", None
        if rule.name == "RIFF (WAV/AVI)":
            form = bytes(data[off+8:off+12])
            return (form in _RIFF_FORMS and form != b"WEBP"), _RIFF_FORMS.get(form)
        if rule.name == "Windows PE/EXE":
            e_lfanew = struct.unpack_from("<I", data, off + 0x3C)[0]
            return (64 <= e_lfanew <= 0x1000 and
                    data[off+e_lfanew:off+e_lfanew+4] == b"PE\x00\x00"), None
        if rule.name == "Linux ELF":
            return data[off+4] in (1, 2) and data[off+5] in (1, 2), None
        if rule.name == "Java Class":
            return 45 <= struct.unpack_from(">H", data, off + 6)[0] <= 80, None
        if rule.name == "BMP Image":
            return (data[off+6:off+10] == b"\x00" * 4 and
                    struct.unpack_from("<I", data, off + 14)[0] in
                    (12, 40, 52, 56, 64, 108, 124)), None
    except (struct.error, IndexError):
        return False, None
    return True, None

def carve_file(path: str, cfg: OCarveConfig, progress_cb=None,
               out_dir: Optional[str] = None) -> List[CarvedFile]:
    """
    Main carving engine. The target is memory-mapped read-only (evidence is
    never modified, files larger than RAM work), header positions are located
    with C-speed find() per rule, then processed in offset order (one rule per
    offset, first matching rule wins). When out_dir is given, each carved
    file is written immediately and a SHA256SUMS manifest is produced.
    """
    size = os.path.getsize(path)
    carved: List[CarvedFile] = []
    if size == 0:
        return carved
    counts: Dict[str, int] = {}
    min_size = max(1, cfg.min_carved_size)

    with open(path, "rb") as f, \
         mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        total = len(data)

        # Pass 1 — locate candidate headers (bounded per rule)
        cand: Dict[int, List[int]] = {}
        scan_cap = max(cfg.max_carve_per_type * 50, 1000)
        for ri, rule in enumerate(CARVING_RULES):
            pos, n = 0, 0
            while n < scan_cap:
                idx = data.find(rule.header, pos)
                if idx == -1: break
                cand.setdefault(idx, []).append(ri)
                pos = idx + 1; n += 1

        # Pass 2 — validate / size / carve in offset order
        offsets  = sorted(cand)
        last_pct = -100.0
        for k, offset in enumerate(offsets):
            pct = offset / total * 100
            if progress_cb and pct - last_pct >= 2:
                progress_cb(pct, offset, total); last_pct = pct
            for ri in cand[offset]:
                rule = CARVING_RULES[ri]
                cnt  = counts.get(rule.name, 0)
                if cnt >= cfg.max_carve_per_type:
                    continue
                okay, ext = _rule_accepts(data, offset, rule)
                if not okay:
                    continue
                end = _find_end(data, offset, rule, total)
                need = max(rule.min_size, min_size)
                if end - offset < need:
                    continue
                chunk = data[offset:end]
                c_obj = CarvedFile(rule, offset, chunk, ext)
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
    if out_dir and carved:
        write_manifest(carved, out_dir)
    return carved

def _pe_size(data, offset: int, total: int) -> Optional[int]:
    """PE image size on disk = end of the furthest raw section."""
    try:
        pe   = offset + struct.unpack_from("<I", data, offset + 0x3C)[0]
        nsec = struct.unpack_from("<H", data, pe + 6)[0]
        opt  = struct.unpack_from("<H", data, pe + 20)[0]
        sec  = pe + 24 + opt
        if not 0 < nsec <= 96 or sec + nsec * 40 > total:
            return None
        end = sec + nsec * 40 - offset
        for i in range(nsec):
            raw_sz, raw_ptr = struct.unpack_from("<II", data, sec + i * 40 + 16)
            if raw_sz:
                end = max(end, raw_ptr + raw_sz)
        return end
    except struct.error:
        return None

def _gzip_size(data, offset: int, max_end: int) -> Optional[int]:
    """Decompress (discarding output) until the gzip member ends."""
    d, pos, step = zlib.decompressobj(31), offset, 1 << 20
    try:
        while pos < max_end and not d.eof:
            d.decompress(data[pos:min(pos + step, max_end)], 1 << 16)
            while d.unconsumed_tail and not d.eof:
                d.decompress(d.unconsumed_tail, 1 << 16)
            pos = min(pos + step, max_end)
    except zlib.error:
        return None
    return pos - offset - len(d.unused_data) if d.eof else None

def _find_end(data, start: int,
              rule: CarvingRule, total: int) -> int:
    """Determine the end offset of a carved region."""
    max_end = min(start + rule.max_size, total)
    name    = rule.name
    offset  = start

    if rule.footer:
        # Search for footer within max_size
        pos = data.find(rule.footer, start + len(rule.header), max_end)
        if pos != -1:
            end = pos + len(rule.footer)
            if name == "ZIP Archive" and pos + 22 <= total:
                # End-of-central-directory: 22 bytes + trailing comment
                clen = struct.unpack_from("<H", data, pos + 20)[0]
                end  = min(pos + 22 + clen, total)
            return end

    # BMP: size at bytes 2-6
    if name == "BMP Image" and offset + 6 <= total:
        bmp_size = struct.unpack_from("<I", data, offset + 2)[0]
        if 54 <= bmp_size <= rule.max_size and offset + bmp_size <= total:
            return offset + bmp_size

    # PE/EXE: exact on-disk size from the section table
    if name == "Windows PE/EXE":
        n = _pe_size(data, offset, total)
        if n and offset + n <= max_end:
            return offset + n

    # GZIP: true end of the compressed member
    if name == "GZIP Archive":
        n = _gzip_size(data, offset, max_end)
        if n:
            return offset + n

    # RIFF: size at bytes 4-8
    if name in ("RIFF (WAV/AVI)", "WebP") and offset + 8 <= total:
        riff_size = struct.unpack_from("<I", data, offset + 4)[0]
        end = offset + 8 + riff_size
        if end <= max_end:
            return end

    # Fallback: use a sliding entropy drop heuristic
    # Find where entropy drops significantly (end of embedded file)
    window = 512
    step   = 256
    prev_ent = shannon_entropy(data[start:start+window])
    for pos in range(start + window, max_end - window, step):
        cur_ent = shannon_entropy(data[pos:pos+window])
        # Sharp entropy drop often indicates end of binary blob
        if prev_ent > 4.0 and cur_ent < 1.5:
            return pos
        prev_ent = cur_ent

    # Last resort: cap at max_size / 4 as conservative estimate
    return min(start + max(rule.max_size // 4, rule.min_size), max_end)
