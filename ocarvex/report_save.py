from __future__ import annotations

from .html_report import report_page
from typing import Dict, List
import json
import os

from .carved_file import CarvedFile
from .helpers import safe_name, ts_compact
from .identity_constants import VERSION

# ═══════════════════════════════════════════════════════════════
# REPORT SAVE
# ═══════════════════════════════════════════════════════════════


def save_report_json(report: Dict, out_dir: str,
                     name: str = "") -> str:
    os.makedirs(out_dir, exist_ok=True)
    fname = f"ocarvex_{safe_name(name)}_{ts_compact()}.json" if name else \
            f"ocarvex_{ts_compact()}.json"
    path  = os.path.join(out_dir, fname)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    return path

def save_report_html(report: Dict, out_dir: str,
                     name: str = "") -> str:
    os.makedirs(out_dir, exist_ok=True)
    fname = f"ocarvex_{safe_name(name)}_{ts_compact()}.html" if name else \
            f"ocarvex_{ts_compact()}.html"
    path  = os.path.join(out_dir, fname)
    with open(path, "w", encoding="utf-8") as f:
        f.write(report_page(report))
    return path

def save_report_txt(report: Dict, carved: List[Dict],
                    out_dir: str, name: str = "") -> str:
    os.makedirs(out_dir, exist_ok=True)
    fname = f"ocarvex_{safe_name(name)}_{ts_compact()}.txt" if name else \
            f"ocarvex_{ts_compact()}.txt"
    path  = os.path.join(out_dir, fname)
    t = report.get("target", {})
    h = report.get("hashes", {})
    e = report.get("entropy", {})

    with open(path, "w", encoding="utf-8") as f:
        f.write(f"OCarveX v{VERSION} — Forensic Report\n")
        f.write(f"{'=' * 60}\n")
        f.write(f"Generated : {report.get('timestamp','')}\n")
        f.write(f"File      : {t.get('name','')}\n")
        f.write(f"Size      : {t.get('size_human','')}\n")
        f.write(f"MD5       : {h.get('md5','')}\n")
        f.write(f"SHA256    : {h.get('sha256','')}\n")
        if e:
            f.write(f"Entropy   : {e.get('global','')}  [{e.get('level','').upper()}]\n")
        f.write(f"\n{'─' * 60}\n")
        f.write(f"Carved Files ({len(carved)})\n{'─' * 60}\n")
        for i, c in enumerate(carved, 1):
            f.write(f"  {i:3d}.  {c['type'][:30]:<32}"
                    f"@ {c['offset']}  "
                    f"size={c['size_human']}  "
                    f"H={c['entropy']:.3f}  {c['state']}  "
                    f"sha256={c.get('sha256', c['md5'])}\n")
        f.write(f"\n{'─' * 60}\n")
        iocs = report.get("iocs", {})
        for k, v in iocs.items():
            if v:
                f.write(f"\nIOC [{k.upper()}]  ({len(v)})\n")
                for item in v[:20]:
                    f.write(f"  {item}\n")
        f.write(f"\n{'=' * 60}\n")
        f.write("owlsec.org — khaled.s.haddad — 2026\n")
    return path

def save_carved_file(carved_obj: CarvedFile, chunk: bytes,
                     out_dir: str, index: int) -> str:
    os.makedirs(out_dir, exist_ok=True)
    fname = (f"{index:04d}_{safe_name(carved_obj.rule.name)}"
             f"_0x{carved_obj.offset:08x}{carved_obj.ext}")
    path  = os.path.join(out_dir, fname)
    with open(path, "xb") as f:          # never overwrite existing evidence
        f.write(chunk)
    return path

def write_manifest(carved: List[CarvedFile], out_dir: str) -> str:
    """sha256sum-compatible manifest for chain of custody."""
    path = os.path.join(out_dir, "SHA256SUMS")
    with open(path, "w", encoding="utf-8") as f:
        for c in carved:
            if c.path:
                f.write(f"{c.sha256}  {os.path.basename(c.path)}\n")
    return path
