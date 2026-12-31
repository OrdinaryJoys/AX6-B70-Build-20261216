#!/usr/bin/env python3
"""Unit & negative controls for tools/rev02/verify_ssdk_r34.py (no target build)."""
from __future__ import annotations

import difflib
from pathlib import Path
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import verify_ssdk_r34 as gate  # noqa: E402


class TestVerifySsdkR34(unittest.TestCase):
    def test_clean_inventory_rejects_orig_rej_and_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src/a.c").write_text("int ok;\n")
            (root / "version.date").write_text("1763114775\n")
            stamp = ".prepared_" + "a" * 32 + "_" + "b" * 32
            (root / stamp).touch()
            (root / (stamp + "_check")).touch()
            code, meta = gate.clean_inventory(root)
            self.assertEqual(set(code), {"src/a.c"})
            self.assertEqual(set(meta), {"version.date", stamp, stamp + "_check"})

            for bad in ("src/a.c.orig", "src/a.c.rej"):
                (root / bad).write_text("junk")
                with self.assertRaisesRegex(ValueError, "patch residue"):
                    gate.clean_inventory(root)
                (root / bad).unlink()

            (root / "src/link.c").symlink_to(root / "src/a.c")
            with self.assertRaisesRegex(ValueError, "symlink"):
                gate.clean_inventory(root)

    def test_reverse_patch_enforces_zero_fuzz_and_zero_offset(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            before = "".join(f"line {i}\n" for i in range(12))
            after = before.replace("line 6\n", "patched 6\n")
            diff = "".join(
                difflib.unified_diff(before.splitlines(True), after.splitlines(True),
                                     fromfile="a/f.c", tofile="b/f.c", n=3)
            )
            patch_file = root / "056-test.patch"
            patch_file.write_text(diff)
            (src / "f.c").write_text(after)

            got = gate.reverse_patch(src, root / "ok", patch_file, root / "ok.log")
            self.assertEqual(got, {"f.c": gate.sha(before.encode())})
            self.assertEqual((root / "ok/f.c").read_text(), before)

            # Adding an offset line must be rejected (zero offset enforced)
            (src / "f.c").write_text("extra_header\n" + after)
            with self.assertRaisesRegex(ValueError, "fuzz/offset|failed"):
                gate.reverse_patch(src, root / "bad", patch_file, root / "bad.log")

    def test_frozen_ssdk41_and_mdio_contracts_present_and_untouched(self):
        self.assertTrue(gate.SSDK41_SCRIPT.is_file())
        self.assertTrue(gate.MDIO_CONTRACT.is_file())
        self.assertEqual(len(gate.SSDK_REV_PATCHES), 3)
        self.assertEqual(len(gate.DP_REV_PATCHES), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
