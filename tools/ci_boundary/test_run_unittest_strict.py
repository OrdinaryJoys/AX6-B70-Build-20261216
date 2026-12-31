#!/usr/bin/env python3
"""Negative & positive controls for tools/ci_boundary/run_unittest_strict.py."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

RUNNER = Path(__file__).resolve().with_name("run_unittest_strict.py")


class TestStrictRunner(unittest.TestCase):
    def invoke(self, code: str, extra: list[str] | None = None):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            test_file = root / "sample_test.py"
            receipt = root / "receipt.jsonl"
            test_file.write_text(code, encoding="utf-8")
            cmd = [sys.executable, "-IB", str(RUNNER), "--receipt", str(receipt),
                   "--label", "sample", str(test_file)]
            if extra:
                cmd.extend(["--", *extra])
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            rows = [json.loads(line) for line in receipt.read_text().splitlines()] if receipt.exists() else []
            return proc, rows

    def test_passing_suite_writes_receipt(self):
        proc, rows = self.invoke(
            "import unittest\n"
            "class T(unittest.TestCase):\n"
            "    def test_ok(self): self.assertEqual(1 + 1, 2)\n"
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["status"], rows[0]["ran"], rows[0]["skipped"]), ("PASS", 1, 0))

    def test_rejects_skip_test(self):
        proc, rows = self.invoke(
            "import unittest\n"
            "class T(unittest.TestCase):\n"
            "    def test_skip(self): self.skipTest('silent skip')\n"
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(rows[0]["status"], "FAIL_SKIPPED_TESTS")
        self.assertEqual(rows[0]["skipped"], 1)

    def test_rejects_module_setup_skip(self):
        proc, rows = self.invoke(
            "import unittest\n"
            "def setUpModule(): raise unittest.SkipTest('disabled')\n"
            "class T(unittest.TestCase):\n"
            "    def test_never_runs(self): pass\n"
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn(rows[0]["status"], ("FAIL_SKIPPED_TESTS", "FAIL_MODULE_SKIP", "FAIL_ZERO_TESTS"))

    def test_rejects_zero_tests(self):
        proc, rows = self.invoke("import unittest\n")
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(rows[0]["status"], "FAIL_ZERO_TESTS")
        self.assertEqual(rows[0]["ran"], 0)

    def test_rejects_assertion_failure(self):
        proc, rows = self.invoke(
            "import unittest\n"
            "class T(unittest.TestCase):\n"
            "    def test_fail(self): self.assertTrue(False)\n"
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(rows[0]["status"], "FAIL")
        self.assertEqual(rows[0]["failures"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
