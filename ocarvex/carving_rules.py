from __future__ import annotations

from typing import List, Optional

# ═══════════════════════════════════════════════════════════════
# CARVING RULES  (header + optional footer + ext + max_size)
# ═══════════════════════════════════════════════════════════════


class CarvingRule:
    """Defines how to carve a specific file type."""
    def __init__(self, name: str, category: str,
                 header: bytes, ext: str,
                 footer: Optional[bytes] = None,
                 max_size: int = 50 * 1024 * 1024,
                 min_size: int = 64):
        self.name     = name
        self.category = category
        self.header   = header
        self.footer   = footer
        self.ext      = ext
        self.max_size = max_size
        self.min_size = min_size

CARVING_RULES: List[CarvingRule] = [
    CarvingRule("JPEG Image",        "IMAGE", b'\xff\xd8\xff', ".jpg",
                footer=b'\xff\xd9', max_size=20*1024*1024),
    CarvingRule("PNG Image",         "IMAGE", b'\x89PNG\r\n\x1a\n', ".png",
                footer=b'\x49\x45\x4e\x44\xae\x42\x60\x82', max_size=20*1024*1024),
    CarvingRule("GIF Image (87a)",   "IMAGE", b'GIF87a', ".gif",
                footer=b'\x00\x3b', max_size=5*1024*1024),
    CarvingRule("GIF Image (89a)",   "IMAGE", b'GIF89a', ".gif",
                footer=b'\x00\x3b', max_size=5*1024*1024),
    CarvingRule("BMP Image",         "IMAGE", b'BM', ".bmp",
                max_size=10*1024*1024, min_size=54),
    CarvingRule("PDF Document",      "DOC",   b'%PDF', ".pdf",
                footer=b'%%EOF', max_size=100*1024*1024),
    CarvingRule("ZIP Archive",       "ARC",   b'PK\x03\x04', ".zip",
                footer=b'PK\x05\x06', max_size=200*1024*1024),
    CarvingRule("GZIP Archive",      "ARC",   b'\x1f\x8b\x08', ".gz",
                max_size=200*1024*1024),
    CarvingRule("BZIP2 Archive",     "ARC",   b'BZh', ".bz2",
                max_size=200*1024*1024),
    CarvingRule("RAR Archive",       "ARC",   b'Rar!\x1a\x07', ".rar",
                max_size=200*1024*1024),
    CarvingRule("XZ Archive",        "ARC",   b'\xfd7zXZ\x00', ".xz",
                footer=b'\x59\x5a', max_size=200*1024*1024),
    CarvingRule("7-Zip Archive",     "ARC",   b'7z\xbc\xaf\x27\x1c', ".7z",
                max_size=200*1024*1024),
    CarvingRule("Linux ELF",         "EXEC",  b'\x7fELF', ".elf",
                max_size=100*1024*1024),
    CarvingRule("Windows PE/EXE",    "EXEC",  b'MZ', ".exe",
                max_size=100*1024*1024, min_size=64),
    CarvingRule("Java Class",        "EXEC",  b'\xca\xfe\xba\xbe', ".class",
                max_size=10*1024*1024),
    CarvingRule("MP3 ID3",           "AUDIO", b'ID3', ".mp3",
                max_size=50*1024*1024),
    CarvingRule("MP3 Frame",         "AUDIO", b'\xff\xfb', ".mp3",
                max_size=50*1024*1024, min_size=128),
    CarvingRule("RIFF (WAV/AVI)",    "MEDIA", b'RIFF', ".riff",
                max_size=200*1024*1024, min_size=12),
    CarvingRule("Matroska MKV",      "MEDIA", b'\x1a\x45\xdf\xa3', ".mkv",
                max_size=500*1024*1024),
    CarvingRule("OGG",               "MEDIA", b'OggS', ".ogg",
                max_size=100*1024*1024),
    CarvingRule("RTF Document",      "DOC",   b'{\\rtf', ".rtf",
                footer=b'}', max_size=50*1024*1024),
    CarvingRule("MS Office OLE2",    "DOC",   b'\xd0\xcf\x11\xe0', ".ole",
                max_size=50*1024*1024, min_size=512),
    CarvingRule("PostScript",        "DOC",   b'%!PS', ".ps",
                footer=b'%%EOF', max_size=20*1024*1024),
    CarvingRule("SQLite DB",         "DB",    b'SQLite format 3', ".sqlite",
                max_size=500*1024*1024, min_size=100),
    CarvingRule("Photoshop PSD",     "IMAGE", b'8BPS', ".psd",
                max_size=200*1024*1024, min_size=26),
    CarvingRule("TIFF LE",           "IMAGE", b'II*\x00', ".tiff",
                max_size=50*1024*1024),
    CarvingRule("TIFF BE",           "IMAGE", b'MM\x00*', ".tiff",
                max_size=50*1024*1024),
    CarvingRule("JPEG 2000",         "IMAGE", b'\x00\x00\x00\x0cjP', ".jp2",
                max_size=20*1024*1024),
    CarvingRule("WebP",              "IMAGE", b'RIFF', ".webp",
                max_size=20*1024*1024, min_size=12),
    CarvingRule("DEX (Android)",     "EXEC",  b'dex\n', ".dex",
                max_size=50*1024*1024, min_size=112),
]

_MAX_HDR_LEN = max(len(r.header) for r in CARVING_RULES)

# rule name → format whose structure gives the exact end (extent.py)
KINDS = {
    "JPEG Image": "jpeg", "PNG Image": "png", "GIF Image (87a)": "gif", "GIF Image (89a)": "gif", "BMP Image": "bmp",
    "PDF Document": "pdf", "ZIP Archive": "zip", "GZIP Archive": "gzip", "BZIP2 Archive": "bzip2", "RAR Archive": "rar",
    "XZ Archive": "xz", "7-Zip Archive": "7z", "Linux ELF": "elf", "Windows PE/EXE": "pe", "Java Class": "class",
    "MP3 ID3": "mp3", "MP3 Frame": "mp3", "RIFF (WAV/AVI)": "riff", "Matroska MKV": "mkv", "OGG": "ogg",
    "RTF Document": "rtf", "MS Office OLE2": "ole", "PostScript": "ps", "SQLite DB": "sqlite", "Photoshop PSD": "psd",
    "TIFF LE": "tiff", "TIFF BE": "tiff", "JPEG 2000": "mp4", "WebP": "webp", "DEX (Android)": "dex",
}
