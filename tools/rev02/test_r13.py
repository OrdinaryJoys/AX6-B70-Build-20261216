"""Independent controls for the R13 prepare and snapshot distinction."""
import argparse
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import r13


class Admission(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()

    def test_actual_authorities(self):
        c, old, (before, after) = r13.policy()
        self.assertEqual(c['base'], '5150a4c38812e8c6273c724a536af604611ce867')
        self.assertEqual(old['locks']['SOURCE_COMMIT'], c['base'])
        self.assertEqual(len(before), 295)
        self.assertEqual(len(after), 295)
        self.assertEqual(sum(len(v) for v in old['prepared'].values()), 17)
        self.assertEqual(len(r13.SOURCES), 5)
        self.assertEqual(len(r13.host.SUITES), 5)
        with self.assertRaisesRegex(ValueError, 'content drift .*ax6-nss-lock'):
            r13.r5.policy()
        args = argparse.Namespace(source_root=self.root, prepared=self.root)
        with self.assertRaisesRegex(ValueError, 'lock SOURCE_COMMIT'):
            r13.host.inputs(args, old)

    def test_lock_positive_and_mutations(self):
        args = argparse.Namespace(source_root=self.root, prepared=self.root)
        locks = dict(SOURCE_COMMIT=r13.SOURCE, SOURCE_QCA_NSS_ECM_PKG_RELEASE='22',
                     SOURCE_PATCHSET_MANIFEST_SHA256=r13.MANIFEST)
        spec = dict(locks=locks, packages={}, prepared={}, source={})
        self.assertEqual(r13.host.inputs(args, spec), {})
        p = self.root / '.github/ax6-nss-lock.env'
        p.parent.mkdir()
        raw = r13.checked(r13.ROOT / '.github/ax6-nss-lock.env', r13.LOCK)
        with patch.object(r13.host, 'ROOT', self.root):
            for key, value in locks.items():
                line = (key + '=' + value + '\n').encode()
                self.assertEqual(raw.count(line), 1)
                for mutant in (raw.replace(line, b''), raw + line, raw.replace(line, line[:-2] + b'X\n')):
                    p.write_bytes(mutant)
                    with self.assertRaisesRegex(ValueError, 'lock ' + key):
                        r13.host.inputs(args, spec)
                    with self.assertRaisesRegex(ValueError, 'content drift'):
                        r13.checked(p, r13.LOCK)

    def test_checkout_modes(self):
        plain = r13.package_digest({'p': [0o644, 'x']})
        self.assertEqual(plain, r13.package_digest({'p': [0o664, 'x']}))
        for mode in (0o775, 0o755):
            self.assertNotEqual(plain, r13.package_digest({'p': [mode, 'x']}))
        for mode in (0o600, 0o777, 0o4644):
            with self.assertRaisesRegex(ValueError, 'source mode'):
                r13.package_digest({'p': [mode, 'x']})

    @patch('builtins.print')
    def test_exact_ecm_diagnostics(self, unused_print):
        import json
        rows = json.loads((r13.HERE / 'ecm-r13-files.json').read_bytes())
        self.assertEqual(r13.identity(rows), r13.ECM_TREE)
        self.assertEqual(len(rows), 177)
        body = dict(rows)
        body['version.date'] = [0o644, 'x']
        body['.prepared_dummy'] = [0o644, 'x']
        with patch.object(r13, 'inventory', return_value=body):
            record = r13.ecm_evidence(self.root, self.root / 'clean.json')
            self.assertEqual(record['differences'], {})
            self.assertEqual(len(record['metadata']), 2)
            k = 'ecm_ax6_guard.c'
            for i, value in enumerate(([0o664, rows[k][1]], [0o644, 'a' * 64], None)):
                if value is None:
                    body.pop(k)
                else:
                    body[k] = value
                record = r13.ecm_evidence(self.root, self.root / f'{i}.json')
                self.assertEqual(record['differences'], {k: dict(expected=rows[k], actual=value)})
                self.assertNotEqual(record['actual'], r13.ECM_TREE)

    def test_prepare_and_projection_are_disjoint(self):
        p = self.root / 'ecm.c'
        p.write_bytes(b'fixture')
        p.chmod(0o644)
        pkg = dict(dir='synthetic', files=1, stamp_count=2, timestamp=1,
                   tree=r13.identity(r13.inventory(self.root)))
        r13.prepared(self.root, pkg, True)
        with self.assertRaisesRegex(ValueError, 'prepare stamp'):
            r13.prepared(self.root, pkg, False)
        for name in ('ecm.c.orig', 'ecm.c.rej', 'extra.c', '.dep_files'):
            extra = self.root / name
            extra.touch()
            with self.assertRaisesRegex(ValueError, 'projection'):
                r13.prepared(self.root, pkg, True)
            extra.unlink()
        stamp = self.root / ('.prepared_' + '1' * 32 + '_' + '2' * 32)
        stamp.touch()
        stamp.with_name(stamp.name + '_check').touch()
        date = self.root / 'version.date'
        date.write_bytes(b'1\n')
        self.assertEqual(len(r13.prepared(self.root, pkg, False)[1]), 2)
        with self.assertRaisesRegex(ValueError, 'projection'):
            r13.prepared(self.root, pkg, True)
        dep = self.root / '.dep_files'
        dep.write_bytes(b'0' * 32 + b'\n')
        with self.assertRaisesRegex(ValueError, 'formal tree'):
            r13.prepared(self.root, pkg, False)
        dep.unlink()
        date.write_bytes(b'2\n')
        with self.assertRaisesRegex(ValueError, 'version.date'):
            r13.prepared(self.root, pkg, False)
        date.write_bytes(b'1\n')
        p.write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'formal tree'):
            r13.prepared(self.root, pkg, False)


if __name__ == '__main__':
    unittest.main()
