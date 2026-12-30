#!/usr/bin/env python3
"""Isolated lock tests. Optional argument is an unmodified upstream history script."""
import argparse
import fcntl
import os
from pathlib import Path
import runpy
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
INJECT = ROOT / ".github/scripts/inject-openclash-history-lock.py"
MOD = runpy.run_path(str(INJECT))
SHELL = shlex.split(os.environ.get("AX6_TEST_SHELL", "/bin/sh"))
FIXTURE = ("#!/bin/sh\n" + MOD["LOCK"] + MOD["OLD_RUN"] + '''
source "/etc/openwrt_release"
if [ "$running" = 1 ]; then
''' + MOD["OLD_ARCH"] + '      CACHE_PATH="$PWD/cache"\n' + MOD["OLD_COPY"])
STUB = '''
logger() { printf '%s\\n' "$*" >> events; }
close_all_conection() { echo close >> events; return "$close_rc"; }
CACHE_PATH_OLD="$PWD/legacy"
HISTORY_PATH_OLD="$PWD/history-old"
HISTORY_PATH="$PWD/history"
'''


class History(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="history-test-", dir=ROOT)
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.script = self.work / "target"
        self.lock = self.work / "history.lock"
        self.lock.write_text("retained")
        self.inode = self.lock.stat().st_ino
        for name in ("opkg.lock", "apk.lock", "cache", "legacy"):
            (self.work / name).write_text(name)

    def inject(self, mode="apply", ok=True):
        p = subprocess.run([sys.executable, str(INJECT), mode, str(self.script)],
                           capture_output=True, text=True, timeout=8)
        self.assertEqual(p.returncode == 0, ok, p.stderr)

    def test_source_contract(self):
        # Exercise the actual upstream file only as data. Never source its helpers.
        src = FIXTURE if SOURCE is None else SOURCE
        self.script.write_text(src)
        self.script.chmod(0o751)
        self.inject("check", False)
        self.inject()
        output = self.script.read_text()
        self.assertNotIn("opkg", output)
        self.assertNotIn("/lib/apk/", output)
        self.assertEqual(output.count('flock -n 6'), 1)
        self.assertEqual(output.count('openclash_history_get.lock'), 1)
        self.assertEqual(self.script.stat().st_mode & 0o777, 0o751)
        self.inject("check")
        self.inject()
        self.assertEqual(self.script.read_text(), output)
        for changed in ('', src.replace("flock -x 881", "flock -s 881"),
                        src + "\n" + MOD["LOCK"], src.replace(MOD["LOCK"], MOD["HELPERS"]),
                        output.replace("flock -n 6", "flock -x 6"),
                        output + "\nrm -f /lib/apk/db/lock\n"):
            self.script.write_text(changed)
            self.inject(ok=False)
            self.assertEqual(self.script.read_text(), changed)

    def exercise(self, *args, fault="", ok=True, **extra):
        # Run the generated lock and publication code using only local dummy files.
        text = MOD["transform"](FIXTURE, False)
        self.assertNotIn("opkg", text)
        self.assertNotIn("/lib/apk/", text)
        text = text.replace('. "/etc/openwrt_release"', ':')
        text = text.replace('/tmp/lock/openclash_history_get.lock', '$PWD/history.lock')
        if fault == "missing":
            text = text.replace("command -v flock", "command -v ax6_missing_flock")
        if fault == "open":
            text = text.replace('$PWD/history.lock', '$PWD/missing/lock')
        prelude = (fault + '() { return 9; }\n') if fault in ("cp", "mv", "cmp") else ""
        env = dict(os.environ, running="1", small_flash_memory="0", core_version="arm64",
                   DISTRIB_ARCH="aarch64", close_rc="0")
        env.update(extra)
        p = subprocess.run(SHELL + ["-c", STUB + prelude + text, "history", *args], env=env,
                           cwd=self.work, capture_output=True, text=True, timeout=4)
        self.assertEqual(p.returncode, 0 if ok else 1, p.stderr)
        if not ok:
            self.assertIn('openclash-history:', p.stderr)
            self.assertIn('user.warn', (self.work / "events").read_text())
        self.assertEqual(self.lock.stat().st_ino, self.inode)
        self.assertEqual(self.lock.read_text(), "retained")
        self.assertFalse(list(self.work.glob("*.tmp.*")))
        for name in ("opkg.lock", "apk.lock"):
            self.assertEqual((self.work / name).read_text(), name)

    def test_contention_and_release(self):
        with self.lock.open("a") as holder:
            fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.exercise(ok=False)
            self.exercise("close_all_conection", ok=False)
            self.assertNotIn('close', (self.work / 'events').read_text().splitlines())
            self.assertFalse((self.work / "history-old").exists())
        self.exercise("close_all_conection")
        self.assertIn("close\n", (self.work / "events").read_text())
        self.exercise("close_all_conection", ok=False, close_rc="6")
        self.exercise()
        self.assertEqual((self.work / "history-old").read_text(), "legacy")
        self.assertFalse((self.work / "history").exists())

    def test_no_lock_no_update(self):
        for fault in ("open", "missing"):
            self.exercise(fault=fault, ok=False)
            self.assertFalse((self.work / "history-old").exists())
        self.exercise(running="0")
        self.assertFalse((self.work / "history-old").exists())

    def test_invalid_destination(self):
        dest = self.work / "history"
        dest.mkdir()
        self.exercise(ok=False, small_flash_memory="1")
        self.assertEqual(list(dest.iterdir()), [])

    def test_arch_and_copy(self):
        dest = self.work / 'history'
        for flag in (dict(DISTRIB_ARCH="mipsel"), dict(core_version="mips"),
                     dict(small_flash_memory="1")):
            self.exercise(**flag)
            self.assertEqual(dest.read_text(), "cache")
            inode = dest.stat().st_ino
            self.exercise(**flag)
            self.assertEqual(dest.stat().st_ino, inode)
            dest.unlink()
        dest.write_text("last good")
        for fault in ("cmp", "cp", "mv"):
            self.exercise(ok=False, fault=fault, small_flash_memory="1")
            self.assertEqual(dest.read_text(), "last good")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, nargs="?")
    args = parser.parse_args()
    SOURCE = args.source.read_text() if args.source else None
    if not shutil.which("flock"):
        parser.error("flock required for the contention test")
    unittest.main(argv=[sys.argv[0]], verbosity=2)
