#!/usr/bin/env python3
"""Offline R5 contract controls. These tests never build or modify a checkout."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
import r13

spec = importlib.util.spec_from_file_location('r5', Path(__file__).with_name('candidate.py'))
r5 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r5)


class Controls(unittest.TestCase):
    def setUp(self):
        # The historical admission function must reject the changed R13 lock.
        with self.assertRaisesRegex(ValueError, r'content drift .*ax6-nss-lock\.env'):
            r5.policy()
        self.c, self.parent, self.rows = r13.policy()
        self.data = json.loads((r5.HERE / 'clients-r5.json').read_bytes())
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def test_lineage(self):
        self.assertEqual(set(self.parent['packages']) | {'qca-nss-ecm', 'mac80211'}, set(self.c['packages']))
        self.assertEqual(len(self.c['changed']), 62)
        self.assertEqual(sum(r['patches'] for r in self.c['packages'].values()), 453)
        self.assertEqual(sum(r['files'] for r in self.c['packages'].values()), 4611)
        self.assertEqual([len(rows) for rows in self.rows], [295, 295])
        self.assertEqual(self.c['extended']['entries'], 1119)
        self.assertFalse(self.c['release_approved'])

    def test_unchanged_inventory_size_is_not_identity(self):
        table = self.data['baseline26']
        table['unexpected'] = table.pop('Makefile')
        with self.assertRaisesRegex(ValueError, 'formal client rows'):
            r5.client_codes(self.c, self.data)

    def test_old_backup_not_admitted(self):
        extra = self.c['clients']['candidate']['removed']
        self.data['baseline26'].update(extra)
        with self.assertRaisesRegex(ValueError, 'file counts'):
            r5.client_codes(self.c, self.data)

    def test_legacy_hashes_cannot_be_invented(self):
        for stage in self.c['clients']:
            bad = copy.deepcopy(self.c)
            bad['clients'][stage]['removed']['nss_qdisc/igs/nss_ifb.h.orig'] = '0' * 64
            with self.assertRaisesRegex(ValueError, 'lineage'):
                r5.client_codes(bad, self.data)

    def test_constant_count_changed_digest(self):
        self.data['changes27']['tunipip6/nss_connmgr_tunipip6_sysctl.c'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'formal client rows'):
            r5.client_codes(self.c, self.data)

    def test_no_other_clients_change(self):
        self.data['changes27']['Makefile'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'file counts'):
            r5.client_codes(self.c, self.data)

    def test_stamp_pairing_and_mode(self):
        source = self.root / 'code'
        source.write_bytes(b'fixture')
        source.chmod(0o644)
        pkg = dict(dir='synthetic', files=1, stamp_count=2, timestamp=1,
                   tree=r5.identity(r5.inventory(self.root)))
        base = '.prepared_' + 'a' * 32 + '_' + 'b' * 32
        (self.root / base).touch()
        check = self.root / (base + '_check')
        check.touch()
        (self.root / 'version.date').write_bytes(b'1\n')
        self.assertEqual(len(r5.prepared(self.root, pkg)[0]), 1)
        check.write_bytes(b'wrong')
        with self.assertRaisesRegex(ValueError, 'nonempty'):
            r5.prepared(self.root, pkg)
        check.write_bytes(b'')
        source.chmod(0o755)
        with self.assertRaisesRegex(ValueError, 'formal tree'):
            r5.prepared(self.root, pkg)
        check.rename(self.root / (base + '_different'))
        with self.assertRaisesRegex(ValueError, 'stamp pairing'):
            r5.prepared(self.root, pkg)

    def test_link_rejection(self):
        real = self.root / 'real'
        real.write_bytes(b'payload')
        link = self.root / 'alias'
        link.symlink_to(real)
        with self.assertRaisesRegex(ValueError, 'linked'):
            r5.inventory(self.root)
        link.unlink()
        os.link(real, link)
        with self.assertRaisesRegex(ValueError, 'linked'):
            r5.inventory(self.root)

    def test_ambiguous_edit_rejected(self):
        for raw in (b'other', b'samesame'):
            with self.assertRaisesRegex(ValueError, 'anchor'):
                r5.change(raw, 'same', 'revision')


if __name__ == '__main__':
    unittest.main()
