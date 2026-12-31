from __future__ import annotations

from typing import Dict, Optional
import hashlib

from .carving_rules import CarvingRule
from .entropy_hash import shannon_entropy
from .helpers import fmt_size

# ═══════════════════════════════════════════════════════════════
# CARVED FILE MODEL
# ═══════════════════════════════════════════════════════════════


class CarvedFile:
    """A file found in the binary stream (offset/size only — the bytes are
    written straight from the read-only mmap, never held in RAM)."""
    def __init__(self, rule: CarvingRule, offset: int, chunk: bytes,
                 ext: Optional[str] = None, complete: bool = True):
        self.rule    = rule
        self.offset  = offset
        self.state   = "complete" if complete else "cut or damaged"
        self.size    = len(chunk)
        self.ext     = ext or rule.ext
        self.entropy = shannon_entropy(chunk[:65536])
        self.md5     = hashlib.md5(chunk).hexdigest()
        self.sha256  = hashlib.sha256(chunk).hexdigest()
        self.path    = ""

    def to_dict(self) -> Dict:
        return {
            "type":     self.rule.name,
            "category": self.rule.category,
            "ext":      self.ext,
            "offset":   hex(self.offset),
            "state":    self.state,
            "size":     self.size,
            "size_human": fmt_size(self.size),
            "entropy":  round(self.entropy, 4),
            "md5":      self.md5,
            "sha256":   self.sha256,
            "file":     self.path,
        }

_RIFF_FORMS = {b"WAVE": ".wav", b"AVI ": ".avi", b"WEBP": ".webp"}
