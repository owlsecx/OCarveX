from __future__ import annotations

# ═══════════════════════════════════════════════════════════════
# CONFIG
# ═══════════════════════════════════════════════════════════════


class OCarveConfig:
    def __init__(self):
        self.chunk_size:         int  = 65_536     # 64 KB chunks
        self.output_dir:         str  = "ocarvex_results"
        self.carved_subdir:      str  = "carved"
        self.save_json:          bool = True
        self.save_txt:           bool = True
        self.save_html:          bool = True
        self.extract_files:      bool = True
        self.max_carve_per_type: int  = 50
        self.min_carved_size:    int  = 64
        self.hex_width:          int  = 16         # bytes per hex row
        self.hex_rows:           int  = 32         # rows to display
        self.strings_min_len:    int  = 6
        self.strings_max:        int  = 800
        self.ent_window:         int  = 4096
        self.ent_step:           int  = 2048
        self.ent_threshold:      float= 7.0

_CFG           = OCarveConfig()
