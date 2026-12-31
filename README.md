<h1 align="center">🦉 OCarveX</h1>

<p align="center"><b>Binary File Carver &amp; Forensic Extractor</b><br/>
magic-signature carving · exact file ends · strings &amp; IOCs · entropy &amp; hashes · hex inspector</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OCarveX/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED FORENSIC USE ONLY.** Carve only data you are permitted to analyse.

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems and data you own or have
> explicit written permission to assess. Unauthorised use is illegal.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · zero external dependencies.

OCarveX recovers embedded files from binary streams — disk images, memory dumps,
unknown blobs — by magic signature. Each carving rule is a header (plus an
optional footer, extension and max size), and the carver walks the stream
(memory-mapped), follows each candidate to its end, validates it and extracts it. It
also pulls strings and IOCs, computes Shannon entropy (with a sliding window)
and cryptographic hashes, offers a hex inspector, supports batch carving over a
directory, and writes JSON/TXT reports plus a manifest of everything recovered.

## 💭 Why I built this

File carving usually means `foremost`/`scalpel` and their config files, or a
heavyweight forensic suite. I wanted a single dependency-free script that carves
by signature, tells me the entropy and hashes of what it finds, hunts IOCs in
the strings, and writes a clean report — something I can drop onto any box and
run against a blob immediately.

## ✨ Features

- **Signature carving** — 30 file types; the structure of each format is followed to its
  exact end, so a carved file equals the original and is marked complete or cut
- **Memory-mapped** read-only: files larger than RAM work, the source is never changed
- **IOC extraction** from recovered strings
- **Forensic scan** — Shannon entropy (sliding window), hashes, hex dump
- **Hex inspector** and **batch carving** over a directory
- **Reports** — HTML / JSON / TXT plus a carved-file manifest
- Interactive menu-driven TUI; CLI options (`-o`, `--no-color`, `-V`)

## ⚙️ Requirements

- **OS:** Linux (Debian / Owl OS / Ubuntu / Kali / Arch)
- **Python:** 3.8+
- **Dependencies:** Python standard library only (no external pip packages required)

## 📥 Install

```bash
git clone https://github.com/owlsecx/OCarveX.git
cd OCarveX
pip install .          # installs the `OCarveX` command
# or: python3 -m ocarvex
```

## 🚀 Usage

```bash
OCarveX                          # interactive menu
OCarveX -o ./recovered           # set the output directory
OCarveX --no-color               # disable ANSI colours
OCarveX -V                       # version
```

Every carve folder holds a `SHA256SUMS` file; check it with `sha256sum -c SHA256SUMS`.

## 🗂️ Project layout

A Python package (`ocarvex/`): `identity_constants`, `colour_design_system`,
`banner`, `help_text`, `helpers`, `carving_rules`, `config`, `entropy_hash`,
`carved_file`, `extent`, `carver`, `htmlkit`, `html_report`, `interrupt`, `ioc`, `forensic`, `report_save`, `hex_inspector`,
`interactive_modules`, `main_menu` and `entry_point`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OCarveX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
