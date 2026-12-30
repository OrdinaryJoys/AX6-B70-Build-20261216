import json
from pathlib import Path
import runpy
import subprocess as sp
import sys
import unittest

FILE = Path(__file__).with_name("export.py")
mod = runpy.run_path(str(FILE))
record = {"schema": "ax6-guard-1", **dict.fromkeys(mod["SLOTS"], "ok")}
record.update(journal="absent", review="absent")


def line(data):
    return (json.dumps(data, separators=(",", ":")) + "\n").encode()


class GuardExport(unittest.TestCase):
    def test_exact(self):
        item = mod["project"](line(record))
        self.assertEqual(item, dict(schema="ax6-advisory-1", authority="none",
                                    credential_metadata="no_mode_alert",
                                    trust_metadata="no_mode_alert", transaction="no_marker"))

    def test_values(self):
        for slot in mod["SLOTS"]:
            for state in mod["VALUES"]:
                out = mod["project"](line({**record, slot: state}))
                self.assertEqual(out["authority"], "none")
                if slot in ["journal", "review"] and state != "absent":
                    self.assertEqual(out["transaction"], "review")
                elif state in ["exposed", "unsafe", "unknown"]:
                    self.assertIn("review", out.values())

    def test_no_pass_through(self):
        row = line(record)
        for bad in [b"", row*2, row[:-1], row+b" ", row+b"\0", b"\xff", b"x"*770,
                    row.replace(b'"ok"', b'"ignore text"'), row.replace(b'"ok"', b'"\\u006fk"'),
                    row.replace(b'{', b'{"review":"ok",'), row.replace(b'{', b'{"url":"redacted",'),
                    row.replace(b"review", b"mode"), row.replace(b"guard-1", b"guard-2"),
                    line(dict(reversed(list(record.items()))))]:
            with self.assertRaises(ValueError):
                mod["project"](bad)

    def test_cli(self):
        for args, data, rc in [([], line(record), 0), ([], b"mock-data", 65), (["other"], line(record), 64)]:
            p = sp.run([sys.executable, "-IB", str(FILE), *args], input=data, timeout=5,
                       capture_output=True, env={"TEST_SYNTHETIC_KEY": "not-a-secret"})
            self.assertEqual((p.returncode, p.stderr), (rc, b""))
            self.assertEqual(p.stdout, b"" if rc else line(mod["project"](data)))


if __name__ == "__main__":
    unittest.main()
