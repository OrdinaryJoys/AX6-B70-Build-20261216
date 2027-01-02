#!/usr/bin/env python3
"""Gate 2 (Hotfix P0-2): Verify every target Ruby script only requires stdlib
modules actually shipped in the target ARM64 OpenWrt Ruby package subset.
Prevents host-Ubuntu full-stdlib false positives like missing ruby-uri/ruby-ipaddr.
"""
from pathlib import Path
import re
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
TARGET_RB_DIRS = (
    ROOT / "AX6-IPQ/openclash-v2/delta",
    ROOT / "AX6-IPQ/files",
)
# Exact stdlib features provided by the 9 target Ruby 4.0.2 packages installed
# via CONFIG_PACKAGE_ruby=y + CONFIG_PACKAGE_ruby-yaml=y (plus OpenClash YAML.rb):
# ruby, ruby-bigdecimal, ruby-date, ruby-digest, ruby-enc, ruby-psych,
# ruby-pstore, ruby-stringio, ruby-yaml.
ALLOWED_TARGET_REQUIRES = {
    "yaml", "YAML", "psych", "date", "digest", "digest/md5", "digest/sha1",
    "digest/sha2", "stringio", "pstore", "bigdecimal",
}
REQ_RE = re.compile(r'^\s*require\s+[\'"]([^\'"]+)[\'"]')


class TestAx6RubyTargetStdlib(unittest.TestCase):
    def test_target_ruby_requires_are_in_target_rootfs_closure(self):
        rb_files = []
        for base in TARGET_RB_DIRS:
            if base.exists():
                rb_files.extend(sorted(base.rglob("*.rb")))
        self.assertGreaterEqual(len(rb_files), 2)
        for rb in rb_files:
            r = subprocess.run(["ruby", "-c", str(rb)], capture_output=True, text=True, timeout=15)
            self.assertEqual(r.returncode, 0, f"Ruby syntax error in {rb}: {r.stderr}")
            for lineno, line in enumerate(rb.read_text(encoding="utf-8").splitlines(), 1):
                m = REQ_RE.match(line)
                if not m:
                    continue
                mod = m.group(1)
                self.assertIn(
                    mod, ALLOWED_TARGET_REQUIRES,
                    f"{rb.relative_to(ROOT)}:{lineno} requires '{mod}', which is NOT packaged in target ARM64 Ruby!",
                )


if __name__ == "__main__":
    unittest.main()
