from __future__ import annotations

from typing import Any, Dict, List

from .helpers import now_str
from .htmlkit import html_bars, html_chip, html_page, html_search, html_table, html_tiles
from .identity_constants import VERSION, __author__, __website__

# ═══════════════════════════════════════════════════════════════
# HTML REPORT
# ═══════════════════════════════════════════════════════════════


def _state(text: str) -> Any:
    return html_chip(text, "ok" if text == "complete" else "high"), "n"


def report_page(report: Dict[str, Any]) -> str:
    """Self-contained page for a carve, a forensic scan or a batch; all text is escaped."""
    target, hashes = report.get("target", {}), report.get("hashes", {})
    meta = [("Generated", report.get("timestamp") or now_str())]
    if target:
        meta += [("File", target["path"]), ("Size", target["size_human"]), ("SHA-256", hashes.get("sha256", ""))]
    body, kind = "", "forensic scan"
    if "batch" in report:
        kind = "batch carve"
        body += html_tiles([("Files", len(report["batch"]), "processed"),
                            ("Carved", sum(s.get("carved", 0) for s in report["batch"]), "files")])
        body += html_table(["File", "Size", "Carved", "Types", "SHA-256", "Folder"],
                           [[s["file"], s.get("size", ""), (str(s.get("carved", "error")), "n"),
                             ", ".join(s.get("types", [])) or s.get("error", ""), s.get("sha256", ""), s.get("carved_dir", "")]
                            for s in report["batch"]])
    if "carved" in report:
        kind = "file carving"
        files = report["carved"]
        whole = sum(f["state"] == "complete" for f in files)
        body += html_tiles([("Carved", len(files), "files"), ("Complete", whole, "files"), ("Cut", len(files) - whole, "files")])
        kinds: Dict[str, int] = {}
        for f in files:
            kinds[f["type"]] = kinds.get(f["type"], 0) + 1
        if len(kinds) > 1:
            body += html_bars("Files by type", sorted(kinds.items(), key=lambda x: -x[1]))
        if files:
            body += "<h2>Carved files</h2>" + html_search("Filter by type, name, hash…") + html_table(
                ["Type", "Offset", "Bytes", "State", "Entropy", "SHA-256", "File"],
                [[f["type"], (f["offset"], "n"), (f"{f['size']:,}", "n"), _state(f["state"]), (str(f["entropy"]), "n"),
                  f["sha256"], f["file"].rsplit("/", 1)[-1]] for f in files], find=True)
        else:
            body += "<h2>No embedded files found</h2>"
    entropy = report.get("entropy")
    if entropy:
        body += html_tiles([("Entropy", f"{entropy['global']:.3f}", entropy["level"]),
                            ("High-entropy zones", entropy["zones"], "windows"),
                            ("Signatures", len(report["signatures"]), "types")])
        poly = report["polyglot"]
        if poly["detected"]:
            body += "<h2>Another file stands behind the end of this one</h2>" + html_table(
                ["Category", "Files"], [[k, (str(n), "n")] for k, n in poly["categories"].items()])
        body += "<h2>Signatures (first bytes only)</h2>" + html_table(
            ["Name", "Hits", "First offset"], [[s["name"], (str(s["hits"]), "n"), (s["first_offset"], "n")] for s in report["signatures"]])
        iocs: List[List[Any]] = [[k, v] for k, values in report["iocs"].items() for v in values]
        if iocs:
            body += f"<h2>Indicators ({len(iocs)})</h2>" + html_search("Filter indicators…") + html_table(["Kind", "Value"], iocs, find=True)
    return html_page("OCarveX", VERSION, f"{__author__} · {__website__}", kind, meta, body)
