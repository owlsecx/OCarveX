from __future__ import annotations

from collections import Counter
from typing import Dict
import hashlib
import math

from .colour_design_system import C

# ═══════════════════════════════════════════════════════════════
# ENTROPY & HASHES
# ═══════════════════════════════════════════════════════════════


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq  = Counter(data)
    total = len(data)
    return -sum((c/total) * math.log2(c/total)
                for c in freq.values() if c > 0)

def safe_hashes(path: str) -> Dict[str, str]:
    md5h = hashlib.md5(); sha1h = hashlib.sha1()
    sha256h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk: break
            md5h.update(chunk); sha1h.update(chunk); sha256h.update(chunk)
    return {"md5": md5h.hexdigest(),
            "sha1": sha1h.hexdigest(),
            "sha256": sha256h.hexdigest()}

def _ent_color(e: float) -> str:
    if e > 7.5: return C.RED + C.BOLD
    if e > 6.5: return C.ORANGE
    if e > 4.0: return C.YELLOW
    return C.GREEN
