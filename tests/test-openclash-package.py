#!/usr/bin/env python3
"""Synthetic files only. Do not contact a feed, install a package or use a release key."""
import hashlib
import importlib.util
import io
from pathlib import Path
import shutil
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("pair", ROOT / "tools/openclash/package_pair.py")
pair = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pair)


class Pair(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)
        self.left = self.root / 'old'
        self.right = self.root / 'new'
        self.original = pair.LOCK
        pair.LOCK = dict(self.original)
        self.addCleanup(setattr, pair, 'LOCK', self.original)
        for name in pair.PATHS:
            p = self.left / name[1:]
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(b'ax6_plugin_gate ax6_job_confirm ax6_job_recover\n'
                          b'exec /usr/libexec/ax6-openclash-transaction apply\n')
            p.chmod(0o755 if name in pair.GUARDS else 0o644)
            if name in pair.LOCK:
                pair.LOCK[name] = pair.digest(p.read_bytes())
        shutil.copytree(self.left, self.right)
        self.resource = self.right / 'usr/lib/lua/luci/model/cbi/openclash/client.lua'
        self.resource.write_text('-- new\n')

    def create(self, before='0.48.002', after='0.48.003', out='pair'):
        pair.build(self.left, self.right, before, after, self.root / out)
        return self.root / out

    def test_reproducible(self):
        a, b = self.create(), self.create(out='again')
        for n in ('old.ipk', 'new.ipk', 'plan'):
            self.assertEqual((a / n).read_bytes(), (b / n).read_bytes())
        rows = (a / 'plan').read_text().splitlines()
        self.assertEqual(len(rows), 201)
        self.assertEqual(len([x for x in rows if x.startswith('keep ')]), 26)
        for i, n in enumerate(('old.ipk', 'new.ipk'), 3):
            self.assertEqual(rows[0].split()[i], hashlib.sha256((a / n).read_bytes()).hexdigest())
            with tarfile.open(a / n) as t:
                self.assertEqual(set(t.getnames()), {'./control.tar.gz', './data.tar.gz', './debian-binary'})
                with tarfile.open(fileobj=io.BytesIO(t.extractfile('./control.tar.gz').read())) as ctl:
                    self.assertEqual(ctl.getnames(), ['./control'])
                    self.assertIn(b'Package: luci-app-openclash\n', ctl.extractfile('./control').read())
                with tarfile.open(fileobj=io.BytesIO(t.extractfile('./data.tar.gz').read())) as data:
                    self.assertEqual([x.name[1:] for x in data if x.isfile()], pair.PATHS)
                    self.assertEqual(data.extractfile('.' + pair.FIRST_BOOT).read(), b'#!/bin/sh\nexit 0\n')
        with self.assertRaises(FileExistsError):
            self.create()

    def test_coordinated_guard_drift(self):
        for name in sorted(self.original):
            for d in (self.left, self.right):
                p = d / name[1:]
                p.write_bytes(p.read_bytes() + b'changed')
            with self.assertRaisesRegex(ValueError, 'guard digest'):
                self.create()
            for d in (self.left, self.right):
                p = d / name[1:]
                p.write_bytes(p.read_bytes()[:-7])

    def test_nonforward_or_invalid(self):
        for v in ('0.48.2', '0.48.001', '1.0.3\nX', '..', '1.2.3-r1', '10000.1.1'):
            with self.assertRaises(ValueError):
                self.create(after=v)

    def test_ownership_and_inventory(self):
        self.resource.chmod(0o777)
        with self.assertRaisesRegex(ValueError, 'mode'):
            self.create()
        self.resource.chmod(0o755)
        with self.assertRaisesRegex(ValueError, 'mode change'):
            self.create()
        self.resource.unlink()
        with self.assertRaisesRegex(ValueError, 'inventory'):
            self.create()
        self.resource.symlink_to(self.left)
        with self.assertRaisesRegex(ValueError, 'links'):
            self.create()
        self.resource.unlink()
        self.resource.write_bytes(b'x')
        (self.right / 'postinst').touch()
        with self.assertRaisesRegex(ValueError, 'inventory'):
            self.create()

    def test_forbidden_lock_manipulation(self):
        for lock in ('/var/lock/opkg.lock', '/lib/apk/db/lock'):
            self.resource.write_text('rm -f ' + lock)
            with self.assertRaisesRegex(ValueError, 'package lock reference'):
                self.create()

    def test_release_locks(self):
        pair.LOCK = self.original
        self.assertEqual(len(pair.LOCK), 14)
        self.assertEqual(pair.LOCK[pair.SHARE + 'openclash_update.sh'],
                         pair.digest((ROOT / '.github/scripts/ax6-openclash-update-entry.sh').read_bytes()))
        self.assertIn(pair.digest(('\n'.join(pair.PATHS)+'\n').encode()),
                      (ROOT / 'AX6-IPQ/files/usr/libexec/ax6-openclash-transaction').read_text())
        with self.assertRaisesRegex(ValueError, 'guard digest'):
            self.create()


if __name__ == '__main__':
    unittest.main()
