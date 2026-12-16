from __future__ import annotations

from typing import Dict
import re

# ═══════════════════════════════════════════════════════════════
# IOC EXTRACTION
# ═══════════════════════════════════════════════════════════════


_RE_URL   = re.compile(r"\bhttps?://[^\s\"\'<>]{6,}\b", re.I)
_RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_RE_IPV4  = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_RE_WPATH = re.compile(r"\b[A-Za-z]:\\[^\s\"\'<>]{3,}\b")
_RE_UPATH = re.compile(r"(?<![\w/])/(?:etc|home|root|tmp|var|usr|bin|opt|dev|proc)/[\w.\-/]{2,}")
_RE_DOM   = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+"
                       r"(?:com|net|org|io|gov|edu|mil|info|biz|ru|cn|de|uk|onion|xyz|top|co)\b",
                       re.I)

def extract_iocs(text: str, iocs: Dict[str, set]):
    """Shared IOC extractor (forensic scan + IOC hunter)."""
    for u in _RE_URL.findall(text):
        if len(u) <= 300:
            iocs["urls"].add(u)
            host = re.sub(r"^https?://", "", u, flags=re.I).split("/")[0].split(":")[0]
            if "." in host and not _RE_IPV4.fullmatch(host):
                iocs["domains"].add(host.lower())
    for e in _RE_EMAIL.findall(text):
        if len(e) <= 254:
            iocs["emails"].add(e)
            iocs["domains"].add(e.rsplit("@", 1)[1].lower())
    for ip in _RE_IPV4.findall(text):
        if all(0 <= int(p) <= 255 for p in ip.split(".")):
            iocs["ips"].add(ip)
    for d in _RE_DOM.findall(text):
        if len(d) <= 253:
            iocs["domains"].add(d.lower())
    for p in _RE_WPATH.findall(text) + _RE_UPATH.findall(text):
        if len(p) <= 260: iocs["paths"].add(p)
