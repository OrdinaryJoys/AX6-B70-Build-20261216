#!/usr/bin/env python3
"""Gate 3 (Hotfix P0-6 / P2-6): Ban non-BusyBox flags and missing utilities
across all target router shell scripts (e.g. flock -w, bare ss -lntu).
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCAN_DIRS = (
    ROOT / "AX6-IPQ/files",
    ROOT / "AX6-IPQ/openclash-v2/delta/root",
    ROOT / "AX6-IPQ/ax6-guard-net/files",
    ROOT / "AX6-IPQ/package-patches/zerotier",
)
BANNED_PATTERNS = (
    (re.compile(r'(?<![A-Za-z0-9_-])flock\s+[^\n#]*-[A-Za-z]*w\b'), "BusyBox flock does NOT support -w (timeout); use flock -n retry loop"),
    (re.compile(r'(?<![A-Za-z0-9_/-])ss\s+-[A-Za-z]*[lntup]'), "iproute2-ss (ss) is not installed in target rootfs; use BusyBox netstat"),
)


class TestAx6BusyboxCompat(unittest.TestCase):
    def test_no_non_busybox_flags_or_missing_bins_in_target_scripts(self):
        scanned = 0
        violations = []
        for base in SCAN_DIRS:
            if not base.exists():
                continue
            for p in sorted(base.rglob("*")):
                if not p.is_file() or p.is_symlink():
                    continue
                if p.suffix in (".rb", ".py", ".lua", ".c", ".h", ".json", ".yaml", ".yml", ".dat", ".mmdb", ".png", ".svg"):
                    continue
                raw = p.read_bytes()
                if b"\x00" in raw[:2048]:
                    continue
                text = raw.decode("utf-8", "replace")
                first = text.splitlines()[0] if text else ""
                is_sh = first.startswith("#!/bin/sh") or first.startswith("#!/bin/bash") or p.suffix == ".sh" or any(
                    seg in p.parts for seg in ("init.d", "uci-defaults", "hotplug.d", "sbin", "bin")
                )
                if not is_sh:
                    continue
                scanned += 1
                for idx, line in enumerate(text.splitlines(), 1):
                    s = line.strip()
                    if not s or s.startswith("#"):
                        continue
                    for pat, reason in BANNED_PATTERNS:
                        if pat.search(s):
                            violations.append(f"{p.relative_to(ROOT)}:{idx}: {reason} -> {s}")
        self.assertGreaterEqual(scanned, 20)
        self.assertEqual(violations, [], "\n".join(violations))


if __name__ == "__main__":
    unittest.main()
