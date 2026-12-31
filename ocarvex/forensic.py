from __future__ import annotations

from .carver import rule_files
from collections import Counter
from typing import Dict, List
from itertools import islice
import math
import mmap
import os
import re

from .carving_rules import CARVING_RULES, _MAX_HDR_LEN
from .colour_design_system import C, color
from .config import OCarveConfig
from .entropy_hash import safe_hashes, shannon_entropy
from .helpers import fmt_size, now_str
from .identity_constants import VERSION
from .ioc import extract_iocs

# ═══════════════════════════════════════════════════════════════
# FORENSIC ANALYSIS
# ═══════════════════════════════════════════════════════════════


def second_files(path: str) -> Dict[str, int]:
    """Categories of complete files that stand behind the end of the file itself."""
    found: List = []
    if not os.path.getsize(path):
        return {}
    with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        for rule in CARVING_RULES:
            for off, size, whole, _ext in islice(rule_files(data, rule), 50):
                if whole:
                    found.append((off, size, rule.category))
    own = [(size, cat) for off, size, cat in found if off == 0]
    if not own:
        return {}
    end = max(own)[0]
    cats: Dict[str, int] = {}
    for off, _size, cat in found:
        if off >= end:
            cats[cat] = cats.get(cat, 0) + 1
    return cats


def forensic_scan(path: str, cfg: OCarveConfig) -> Dict:
    """Full binary forensic analysis (signatures, entropy, IOCs, strings, PE)."""
    size = os.path.getsize(path)
    name = os.path.basename(path)
    hashes = safe_hashes(path)

    # Signatures
    sig_hits: Dict[str, List[int]] = {}
    sig_total: Dict[str, int]      = {}
    ent_zones: List[Dict] = []
    strings_seen: set      = set()
    strings_sample: List[str] = []
    iocs: Dict[str, set]   = {
        "urls": set(), "ips": set(), "domains": set(),
        "emails": set(), "paths": set()
    }
    ent_buf  = b""
    ent_next = 0            # absolute offset of the next entropy window
    sig_tail = b""          # last (_MAX_HDR_LEN-1) bytes, for boundary hits
    ioc_tail = ""
    tail_a   = b""
    tail_u   = b""
    counter_freq = [0] * 256
    total_bytes  = 0
    processed    = 0

    with open(path, "rb") as f:
        while True:
            chunk = f.read(cfg.chunk_size)
            if not chunk:
                break

            # Byte frequency for global entropy
            for b, n in Counter(chunk).items():
                counter_freq[b] += n
            total_bytes += len(chunk)

            # Signature scan — the carried tail lets headers that straddle a
            # chunk boundary be found; matches lying wholly inside the tail
            # were already counted in the previous chunk and are skipped.
            window = sig_tail + chunk
            base   = processed - len(sig_tail)
            for rule in CARVING_RULES:
                hdr   = rule.header
                hlen  = len(hdr)
                start = 0
                hits  = sig_hits.setdefault(rule.name, [])
                while True:
                    pos = window.find(hdr, start)
                    if pos == -1:
                        break
                    start = pos + 1
                    if pos + hlen <= len(sig_tail):
                        continue
                    sig_total[rule.name] = sig_total.get(rule.name, 0) + 1
                    if len(hits) < 12:
                        hits.append(base + pos)
            sig_tail = window[-(_MAX_HDR_LEN - 1):]

            # Local entropy
            ent_buf = ent_buf + chunk
            end_off   = processed + len(chunk)
            buf_start = end_off - len(ent_buf)
            # Only evaluate windows not seen before (no duplicate zones)
            while ent_next + cfg.ent_window <= end_off:
                i = ent_next - buf_start
                if i >= 0:
                    w   = ent_buf[i:i+cfg.ent_window]
                    ent = shannon_entropy(w)
                    if ent >= cfg.ent_threshold:
                        ent_zones.append({
                            "offset":  ent_next,
                            "entropy": round(ent, 5),
                            "size":    cfg.ent_window,
                        })
                        if len(ent_zones) > 50:
                            ent_zones.sort(
                                key=lambda z: z["entropy"], reverse=True)
                            ent_zones = ent_zones[:50]
                ent_next += cfg.ent_step
            # keep only the bytes still needed by future windows
            ent_buf = ent_buf[max(0, ent_next - buf_start):]

            # Strings (ASCII ≥ 6 chars)
            if len(strings_sample) < cfg.strings_max:
                data_a = tail_a + chunk
                for m in re.finditer(rb"[ -~]{%d,}" % cfg.strings_min_len,
                                     data_a):
                    t = m.group(0).decode("ascii", errors="ignore").strip()
                    if t and t not in strings_seen:
                        strings_seen.add(t)
                        strings_sample.append(t)
                        if len(strings_sample) >= cfg.strings_max:
                            break
                tail_a = data_a[-4096:] if len(data_a) > 4096 else data_a

                # UTF-16LE
                if len(strings_sample) < cfg.strings_max:
                    data_u = tail_u + chunk
                    for m in re.finditer(rb"(?:[\x20-\x7E]\x00){%d,}" % cfg.strings_min_len,
                                         data_u):
                        t = m.group(0).decode("utf-16le", errors="ignore").strip()
                        if t and t not in strings_seen:
                            strings_seen.add(t)
                            strings_sample.append(t)
                            if len(strings_sample) >= cfg.strings_max:
                                break
                    tail_u = data_u[-4096:] if len(data_u) > 4096 else data_u

            # IOCs (512-char overlap so boundary-split indicators are kept)
            text     = ioc_tail + chunk.decode("utf-8", errors="ignore")
            extract_iocs(text, iocs)
            ioc_tail = text[-512:]

            processed += len(chunk)
            print(f"\r  {color('[*]', C.CYAN)}  "
                  f"{fmt_size(processed)} / {fmt_size(size)}"
                  "         ", end="", flush=True)

    print()

    # Global entropy
    global_ent = 0.0
    if total_bytes:
        for c in counter_freq:
            if c > 0:
                p = c / total_bytes
                global_ent -= p * math.log2(p)

    # Polyglot check — signatures alone prove nothing: two letters like "BM"
    # occur in every large file, so only complete files count
    cats = second_files(path)
    polyglot = bool(cats)

    # Signature list
    sig_list = [{"name": n, "hits": sig_total.get(n, len(h)),
                 "first_offset": hex(h[0]), "offsets": [hex(o) for o in h]}
                for n, h in sig_hits.items() if h]

    return {
        "tool": "OCarveX", "version": f"v{VERSION}",
        "developer": "khaled.s.haddad", "website": "owlsec.org",
        "timestamp": now_str(),
        "target": {"name": name, "path": os.path.abspath(path),
                   "size": size, "size_human": fmt_size(size)},
        "hashes": hashes,
        "entropy": {"global": round(global_ent, 6),
                    "level":  ("high"     if global_ent > 7.5 else
                               "moderate" if global_ent > 6.5 else "low"),
                    "zones":  len(ent_zones)},
        "entropy_zones": [{"offset": hex(z["offset"]),
                           "entropy": z["entropy"]} for z in ent_zones[:50]],
        "signatures":  sig_list,
        "polyglot":    {"detected": polyglot, "categories": cats},
        "strings":     strings_sample[:cfg.strings_max],
        "iocs": {k: sorted(v)[:300] for k, v in iocs.items()},
    }
