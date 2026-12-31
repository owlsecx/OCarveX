from __future__ import annotations

from .report_save import save_report_html
from typing import Dict, List, Optional
import json
import os
import re
import time

from .banner import banner
from .carver import carve_file
from .carving_rules import CARVING_RULES
from .colour_design_system import C, color
from .config import _CFG
from .entropy_hash import _ent_color, safe_hashes, shannon_entropy
from .forensic import forensic_scan
from .helpers import _prompt, _prompt_bool, _prompt_int, _prompt_path, alert, clean_path, clear, err, fmt_size, nfo, now_str, ok, print_header, row, safe_name, section, ts_compact, warn
from .hex_inspector import hex_dump, unique_dir
from .identity_constants import VERSION
from .ioc import extract_iocs
from .report_save import save_report_json, save_report_txt

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════


_LAST_REPORT: Optional[Dict] = None


def module_carve_file():
    global _LAST_REPORT
    clear(); banner()
    print_header("Carve File — Extract Embedded Files")
    print()

    path = _prompt_path("Binary file path")
    if not path or not os.path.isfile(path):
        err("File not found."); return
    if not os.access(path, os.R_OK):
        err("Permission denied."); return

    size = os.path.getsize(path)
    if size == 0:
        err("File is empty."); return
    cfg  = _CFG
    nfo(f"File: {os.path.basename(path)}  ({fmt_size(size)})")
    nfo(f"Rules: {len(CARVING_RULES)} file types  |  "
        f"max {cfg.max_carve_per_type} per type")
    print()

    if size > 500 * 1024 * 1024:
        warn("File > 500 MB — carving is memory-mapped but may take a while.")
        if not _prompt_bool("Continue?", True):
            return

    def prog(pct, off, total):
        print(f"\r  {color('[*]', C.CYAN)}  "
              f"{pct:.0f}%  {fmt_size(off)} / {fmt_size(total)}"
              "         ", end="", flush=True)

    carved_dir = ""
    if cfg.extract_files:
        carved_dir = unique_dir(os.path.join(
            cfg.output_dir, cfg.carved_subdir,
            safe_name(os.path.basename(path)) + f"_{ts_compact()}"))
    t0    = time.time()
    carved = carve_file(path, cfg, progress_cb=prog, out_dir=carved_dir or None)
    elapsed = time.time() - t0
    print()

    if not carved:
        warn("No embedded files found."); 
    else:
        section(f"Carved Files — {len(carved)} found  "
                f"({elapsed:.1f}s)")
        for i, c in enumerate(carved, 1):
            ec = _ent_color(c.entropy)
            print("  " + color("│", C.YELLOW) + "  " +
                  color(f"{i:3d}.", C.DIM) + "  " +
                  color(c.rule.name[:28].ljust(30), C.WHITE) +
                  color(f"  @ {hex(c.offset):<10}", C.CYAN) +
                  color(fmt_size(c.size).rjust(10), C.YELLOW) +
                  color(f"  H={c.entropy:.3f}", ec) +
                  color(f"  {c.state}", C.GREEN if c.state == "complete" else C.ORANGE))

    if carved_dir and not carved:
        try: os.rmdir(carved_dir)            # nothing carved — no empty dirs
        except OSError: pass
        carved_dir = ""
    if carved and carved_dir:
        ok(f"Extracted {len(carved)} file(s) → {carved_dir}")
        ok(f"Manifest: {os.path.join(carved_dir, 'SHA256SUMS')}  "
           f"(verify: sha256sum -c SHA256SUMS)")

    # Report
    carved_dicts = [c.to_dict() for c in carved]
    report = {
        "tool": "OCarveX", "version": f"v{VERSION}",
        "developer": "khaled.s.haddad", "website": "owlsec.org",
        "timestamp": now_str(), "elapsed_s": round(elapsed, 2),
        "hashes": safe_hashes(path),
        "target": {"name": os.path.basename(path),
                   "path": os.path.abspath(path),
                   "size": size, "size_human": fmt_size(size)},
        "carved": carved_dicts,
        "carved_count": len(carved),
        "carved_dir": carved_dir if carved else "",
    }
    _LAST_REPORT = report

    if cfg.save_json:
        jp = save_report_json(report, cfg.output_dir,
                              os.path.basename(path))
        ok(f"JSON: {jp}")
    if cfg.save_txt:
        tp = save_report_txt(report, carved_dicts,
                             cfg.output_dir, os.path.basename(path))
        ok(f"TXT : {tp}")
    if cfg.save_html:
        hp = save_report_html(report, cfg.output_dir,
                              os.path.basename(path))
        ok(f"HTML: {hp}")

def module_forensic_scan():
    global _LAST_REPORT
    clear(); banner()
    print_header("Forensic Scan — Full Binary Analysis")
    print()

    path = _prompt_path("Binary file path")
    if not path or not os.path.isfile(path):
        err("File not found."); return

    cfg  = _CFG
    size = os.path.getsize(path)
    nfo(f"Scanning: {os.path.basename(path)}  ({fmt_size(size)})")
    print()

    t0     = time.time()
    report = forensic_scan(path, cfg)
    elapsed= time.time() - t0
    report["elapsed_s"] = round(elapsed, 2)
    _LAST_REPORT = report

    # Display
    h  = report.get("hashes", {})
    e  = report.get("entropy", {})
    sl = report.get("signatures", [])

    section("Hashes")
    row("MD5",    h.get("md5","—"),    val_color=C.DIM)
    row("SHA1",   h.get("sha1","—"),   val_color=C.DIM)
    row("SHA256", h.get("sha256","—"), val_color=C.DIM)

    section("Entropy")
    ent = e.get("global", 0.0)
    ec  = _ent_color(ent)
    row("Global H", color(f"{ent:.6f}", ec))
    row("Level",    color(e.get("level","—").upper(), ec))
    row("Hot zones",e.get("zones", 0),
        val_color=C.ORANGE if e.get("zones",0) else C.DIM)

    section(f"Signatures  ({len(sl)} types found, first bytes only)")
    for s in sl:
        for rule in CARVING_RULES:
            if rule.name == s["name"]:
                cc = (C.RED if rule.category == "EXEC" else
                      C.ORANGE if rule.category == "ARC" else
                      C.CYAN)
                print("  " + color("│", C.YELLOW) + "  " +
                      color(rule.category.ljust(8), cc) +
                      color(s["name"][:32].ljust(34), C.WHITE) +
                      color(f"hits={s['hits']}", C.DIM))
                break

    poly = report.get("polyglot", {})
    if poly.get("detected"):
        alert(f"Another file stands behind the end of this one — "
              f"{list(poly.get('categories',{}).keys())}")

    iocs = report.get("iocs", {})
    ioc_total = sum(len(v) for v in iocs.values())
    if ioc_total:
        section("IOC Summary")
        for k, v in iocs.items():
            if v:
                row(k.capitalize(), len(v), val_color=C.MAGENTA)

    if cfg.save_json:
        jp = save_report_json(report, cfg.output_dir,
                              os.path.basename(path))
        ok(f"JSON: {jp}")
    if cfg.save_txt:
        tp = save_report_txt(report, [], cfg.output_dir,
                             os.path.basename(path))
        ok(f"TXT : {tp}")
    if cfg.save_html:
        hp = save_report_html(report, cfg.output_dir,
                              os.path.basename(path))
        ok(f"HTML: {hp}")

def module_hex_inspector():
    clear(); banner()
    print_header("Hex Inspector")
    print()

    path = _prompt_path("File path")
    if not path or not os.path.isfile(path):
        err("File not found."); return

    size      = os.path.getsize(path)
    cfg       = _CFG
    row_count = _prompt_int("Rows to show", cfg.hex_rows, 4, 512)
    bytes_to_read = row_count * cfg.hex_width

    offset_str = _prompt("Start offset (hex 0x.. or decimal)", "0")
    try:
        offset = int(offset_str, 16) if offset_str.lower().startswith("0x") \
                 else int(offset_str)
    except ValueError:
        warn("Invalid offset — using 0."); offset = 0
    if not 0 <= offset < max(size, 1):
        warn(f"Offset outside file (size {size}) — using 0."); offset = 0

    with open(path, "rb") as f:
        f.seek(offset)
        data = f.read(bytes_to_read)

    section(f"{os.path.basename(path)}  "
            f"offset={hex(offset)}  "
            f"({fmt_size(len(data))} of {fmt_size(size)})")
    print()
    print(hex_dump(data, offset, cfg.hex_width, row_count))

    # Entropy of this region
    ent = shannon_entropy(data)
    ec  = _ent_color(ent)
    print()
    row("Region entropy", color(f"{ent:.4f}", ec))

def module_string_extractor():
    clear(); banner()
    print_header("String Extractor")
    print()

    path = _prompt_path("File path")
    if not path or not os.path.isfile(path):
        err("File not found."); return

    cfg       = _CFG
    min_len   = _prompt_int("Min string length", cfg.strings_min_len, 4, 50)
    max_count = _prompt_int("Max strings to extract", cfg.strings_max, 10, 100000)

    seen: set       = set()
    sample: List[str] = []
    tail_a  = b""; tail_u = b""

    with open(path, "rb") as f:
        while len(sample) < max_count:
            chunk = f.read(cfg.chunk_size)
            if not chunk: break

            # ASCII
            data_a = tail_a + chunk
            for m in re.finditer(rb"[ -~]{%d,}" % min_len, data_a):
                t = m.group(0).decode("ascii", errors="ignore").strip()
                if t and t not in seen:
                    seen.add(t); sample.append(t)
                    if len(sample) >= max_count: break
            tail_a = data_a[-4096:] if len(data_a) > 4096 else data_a

            # UTF-16LE
            if len(sample) < max_count:
                data_u = tail_u + chunk
                for m in re.finditer(rb"(?:[\x20-\x7E]\x00){%d,}" % min_len, data_u):
                    t = m.group(0).decode("utf-16le", errors="ignore").strip()
                    if t and t not in seen:
                        seen.add(t); sample.append(t)
                        if len(sample) >= max_count: break
                tail_u = data_u[-4096:] if len(data_u) > 4096 else data_u

    section(f"Strings — {len(sample)} found")
    limit = min(_prompt_int("Show how many?", 50, 1, len(sample) or 1),
                len(sample))
    for s in sample[:limit]:
        print("  " + color("│", C.YELLOW) + "  " +
              color(s[:80], C.DIM + C.WHITE))

    if sample and _prompt_bool("Save all strings to file?"):
        os.makedirs(cfg.output_dir, exist_ok=True)
        out = os.path.join(cfg.output_dir,
                           f"ocarvex_strings_{safe_name(os.path.basename(path))}_{ts_compact()}.txt")
        with open(out, "w", encoding="utf-8") as f:
            f.write("\n".join(sample))
        ok(f"Saved: {out}")

def module_ioc_hunter():
    clear(); banner()
    print_header("IOC Hunter")
    print()

    path = _prompt_path("File path")
    if not path or not os.path.isfile(path):
        err("File not found."); return

    cfg  = _CFG
    iocs: Dict[str, set] = {
        "urls": set(), "ips": set(), "domains": set(),
        "emails": set(), "paths": set()
    }

    tail = ""
    with open(path, "rb") as f:
        while True:
            chunk = f.read(cfg.chunk_size)
            if not chunk: break
            text = tail + chunk.decode("utf-8", errors="ignore")
            extract_iocs(text, iocs)
            tail = text[-512:]

    total = sum(len(v) for v in iocs.values())
    if total == 0:
        warn("No IOCs found."); return

    for k, v in iocs.items():
        if v:
            section(f"{k.upper()}  ({len(v)} found)")
            for item in sorted(v)[:20]:
                print("  " + color("│", C.YELLOW) + "  " +
                      color(str(item)[:72], C.GREEN))

    if _prompt_bool("Save IOCs to JSON?"):
        data = {k: sorted(v) for k, v in iocs.items()}
        os.makedirs(cfg.output_dir, exist_ok=True)
        out = os.path.join(cfg.output_dir,
                           f"ocarvex_iocs_{safe_name(os.path.basename(path))}_{ts_compact()}.json")
        with open(out, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        ok(f"Saved: {out}")

def module_batch_carve():
    global _LAST_REPORT
    clear(); banner()
    print_header("Batch Carve — Folder")
    print()

    folder = _prompt_path("Folder path")
    if not folder or not os.path.isdir(folder):
        err("Directory not found."); return
    cfg     = _CFG
    recurse = _prompt_bool("Include sub-folders?", False)

    out_abs = os.path.abspath(cfg.output_dir)
    files: List[str] = []
    for root, dirs, names in os.walk(folder):
        # never re-carve our own output
        dirs[:] = sorted(d for d in dirs
                         if os.path.abspath(os.path.join(root, d)) != out_abs)
        for n in sorted(names):
            fp = os.path.join(root, n)
            if os.path.isfile(fp) and not os.path.islink(fp) \
                    and os.path.getsize(fp) > 0:
                files.append(fp)
        if not recurse:
            break
    if not files:
        warn("No files found."); return

    nfo(f"Found {len(files)} file(s)")
    summary = []
    batch_dir = unique_dir(os.path.join(cfg.output_dir, cfg.carved_subdir,
                                        f"batch_{ts_compact()}"))

    for i, fp in enumerate(files, 1):
        fname = os.path.relpath(fp, folder)
        nfo(f"Carving: {fname[:50]}")
        try:
            sub = (os.path.join(batch_dir, f"{i:04d}_{safe_name(os.path.basename(fp))}")
                   if cfg.extract_files else None)
            carved = carve_file(fp, cfg, out_dir=sub)
            summary.append({
                "file":   fname,
                "size":   fmt_size(os.path.getsize(fp)),
                "sha256": safe_hashes(fp)["sha256"],
                "carved": len(carved),
                "types":  sorted({c.rule.name for c in carved}),
                "carved_dir": sub if carved else "",
            })
            ok(f"{fname[:40].ljust(42)}  → {len(carved)} files carved")
        except (OSError, ValueError) as e:
            err(f"{fname[:40]}: {e}")
            summary.append({"file": fname, "error": str(e)})

    _LAST_REPORT = {"batch": summary}
    section("Batch Summary")
    total_carved = sum(s.get("carved", 0) for s in summary)
    row("Files processed", len(summary))
    row("Total carved",    total_carved, val_color=C.GREEN)
    if total_carved and cfg.extract_files:
        row("Output",      batch_dir)
    else:
        try: os.rmdir(batch_dir)
        except OSError: pass

    if cfg.save_json:
        p = save_report_json({"batch": summary}, cfg.output_dir,
                             "batch")
        ok(f"JSON: {p}")
    if cfg.save_html:
        ok(f"HTML: {save_report_html(_LAST_REPORT, cfg.output_dir, 'batch')}")

def module_last_report():
    clear(); banner()
    print_header("Last Report")
    print()

    if _LAST_REPORT is None:
        warn("No report yet — run an operation first."); return

    if "batch" in _LAST_REPORT:
        for s in _LAST_REPORT["batch"]:
            print("  " + color("│", C.YELLOW) + "  " +
                  color(s.get("file","?")[:40].ljust(42), C.WHITE) +
                  color(f"carved={s.get('carved','?')}", C.GREEN))
    elif "carved" in _LAST_REPORT:
        for c in _LAST_REPORT["carved"][:30]:
            ec = _ent_color(c.get("entropy", 0))
            print("  " + color("│", C.YELLOW) + "  " +
                  color(c["type"][:30].ljust(32), C.WHITE) +
                  color(f"@ {c['offset']:<12}", C.CYAN) +
                  color(c["size_human"].rjust(10), C.YELLOW) +
                  color(f"  H={c['entropy']:.3f}", ec))
    else:
        print(color(json.dumps(_LAST_REPORT, indent=2)[:3000], C.DIM))

def module_settings():
    clear(); banner()
    print_header("Settings")
    print()
    cfg = _CFG

    section("Carving")
    row("Max carve/type",  cfg.max_carve_per_type)
    row("Min carved size", cfg.min_carved_size)
    row("Extract files",   cfg.extract_files)
    row("Chunk size",      fmt_size(cfg.chunk_size))

    section("Strings")
    row("Min length",      cfg.strings_min_len)
    row("Max strings",     cfg.strings_max)

    section("Entropy")
    row("Window",          cfg.ent_window)
    row("Step",            cfg.ent_step)
    row("Threshold",       cfg.ent_threshold)

    section("Output")
    row("Output dir",      cfg.output_dir)
    row("Carved subdir",   cfg.carved_subdir)
    row("Save JSON",       cfg.save_json)
    row("Save TXT",        cfg.save_txt)
    row("Save HTML",       cfg.save_html)
    row("Hex width",       cfg.hex_width)
    row("Hex rows",        cfg.hex_rows)

    print()
    if not _prompt_bool("Edit settings?"):
        return

    cfg.max_carve_per_type = _prompt_int("Max carve per type",
                                          cfg.max_carve_per_type, 1, 500)
    cfg.min_carved_size    = _prompt_int("Min carved size (bytes)",
                                          cfg.min_carved_size, 1, 1024*1024)
    cfg.extract_files      = _prompt_bool("Extract carved files to disk?",
                                           cfg.extract_files)
    cfg.strings_min_len    = _prompt_int("Min string length",
                                          cfg.strings_min_len, 4, 50)
    cfg.strings_max        = _prompt_int("Max strings",
                                          cfg.strings_max, 10, 10000)
    try:
        thr = float(_prompt("Entropy threshold (0-8)", str(cfg.ent_threshold)))
        if not 0.0 <= thr <= 8.0:
            raise ValueError
        cfg.ent_threshold = thr
    except ValueError:
        warn("Invalid threshold — kept " + str(cfg.ent_threshold))
    new_out = clean_path(_prompt("Output directory", cfg.output_dir))
    if new_out:
        try:
            os.makedirs(new_out, exist_ok=True)
            if not os.access(new_out, os.W_OK):
                raise PermissionError("not writable")
            cfg.output_dir = new_out
        except OSError as e:
            warn(f"Output directory unchanged ({e})")
    cfg.save_json          = _prompt_bool("Save JSON reports?", cfg.save_json)
    cfg.save_txt           = _prompt_bool("Save TXT reports?",  cfg.save_txt)
    cfg.save_html          = _prompt_bool("Save HTML reports?", cfg.save_html)
    cfg.hex_width          = _prompt_int("Hex dump width",  cfg.hex_width, 8, 32)
    cfg.hex_rows           = _prompt_int("Hex dump rows",   cfg.hex_rows,  4, 256)
    print()
    ok("Settings updated.")
