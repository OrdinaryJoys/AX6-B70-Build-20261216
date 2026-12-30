import contextlib
import datetime as dt
import io
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

import rd02 as r

OLD = '00000000-0000-4000-8000-000000000001'
NEW = '00000000-0000-4000-8000-000000000002'
OTHER = '00000000-0000-4000-8000-000000000003'
NOW = r.stamp('2026-12-27T12:15:00Z')
WINDOW = 'fixture-20261227'
TAG = '20261227b'


def put(root, name, data):
    f = root/name
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_bytes(data)
    return r.digest(data)


def fixture(b, now=NOW):
    def when(offset):
        return (now+dt.timedelta(seconds=offset)).strftime('%Y-%m-%dT%H:%M:%SZ')
    parts = {'mtd%d' % i: r.digest(str(i).encode()) for i in range(14)}
    root = {k: put(b, 'rootfs-pins/'+v, k.encode()) for k, v in r.ROOT.items()}
    h = r.hashlib.sha256()
    with (b/f'mtd12-rootfs-{TAG}.bin').open('wb') as f:
        for n in range(0, r.MTD_SIZE, 1024*1024):
            data = b'Z'*min(1024*1024, r.MTD_SIZE-n)
            h.update(data)
            f.write(data)
    capture = h.hexdigest()
    plan = dict(window=WINDOW, tag=TAG, opens=when(-300), expires=when(600),
                old_boot=OLD, old_rev='r0-1234567', target_rev='r0-7654321',
                kernel='6.18.38', image_sha=put(b, 'image.bin', b'image'),
                rollback_sha=put(b, 'rollback.bin', b'rollback'),
                webproven_sha=put(b, 'webproven.bin', b'other'),
                signer_sha=r.digest(b'opaque'), signer_fp='a'*16, rootfs=root,
                previous_partitions=parts.copy(), mtd_before=capture, mtd_after=capture,
                overlay_sha=put(b, f'overlay-upper-{TAG}.tar.gz', b'fake-ov'),
                config_sha=put(b, f'config-backup-{TAG}.tar.gz', b'fake-cf'))
    parts['mtd12'] = capture
    put(b, 'device-mtd-sha256.txt', ''.join(f'{k} {v}\n' for k, v in parts.items()).encode())
    summary = dict(backup_at=when(-60), firmware=plan['old_rev'], kernel=plan['kernel'],
                   snapshot_boot_id=OLD, partitions=14, config_backup_bytes=7, overlay_bytes=7,
                   mtd12_raw_bytes=r.MTD_SIZE, mtd12_raw_sha=capture, refresh_note='fixture')
    put(b, 'SUMMARY.txt', ''.join(f'{k}={v}\n' for k, v in summary.items()).encode())
    return plan


class TestPins(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=Path(__file__).absolute().parent)
        self.addCleanup(tmp.cleanup)
        self.b = b = Path(tmp.name)
        self.real_size = r.MTD_SIZE
        resize = patch.object(r, 'MTD_SIZE', 1024)
        resize.start()
        self.addCleanup(resize.stop)
        self.m, self.plan, self.ev = b/'manifest', b/'plan', b/'observed'
        self.p = p = fixture(b)
        self.obs = dict(
            preflight=dict(boot=OLD, revision=p['old_rev'], live_mtd12=p['mtd_before']),
            d01=dict(boot=OLD, revision=p['old_rev'], remote_image=p['image_sha'],
                     signer_sha=p['signer_sha'], signer_fp=p['signer_fp']),
            boot=dict(new_boot=NEW, revision=p['target_rev']),
            health=dict(new_boot=NEW, current_boot=NEW, revision=p['target_rev'],
                        rootfs=p['rootfs'], signer_sha=p['signer_sha'], signer_fp=p['signer_fp']))

    def issue(self, raw=None):
        h = put(self.b, 'plan', raw if raw is not None else r.canon(self.p))
        self.sha = r.issue(self.b, self.plan, h, self.m, NOW)

    def verify(self, stage, previous=None, now=NOW, **kw):
        if previous is None and stage in ('d01', 'boot'):
            previous = r.digest(r.canon(self.verify(r.STAGES[r.STAGES.index(stage)-1], now=now)))
        e = dict(window=WINDOW, stage=stage, manifest_sha=self.sha, observed=self.obs[stage])
        e.update(kw)
        self.ev.write_bytes(r.canon(e))
        return r.verify(self.b, self.m, self.sha, WINDOW, stage, self.ev, now, previous)

    def test_four_consumers(self):
        self.issue()
        self.assertEqual(stat.S_IMODE(self.m.stat().st_mode), 0o400)
        self.assertEqual(self.verify('preflight')['pins']['EXPECT_B65_BOOT'], OLD)
        self.assertEqual(self.verify('d01')['pins']['EXPECT_IMAGE_SHA'], self.p['image_sha'])
        h = r.digest(r.canon(self.verify('boot')))
        pins = self.verify('health', h)['pins']
        self.assertEqual((pins['NEW_BOOT'], pins['OLD_BOOT']), (NEW, OLD))
        self.assertEqual(pins['EXPECT_CUSTOM_FW'], self.p['rootfs']['CUSTOM_FW'])
        self.assertRaises(FileExistsError, self.issue)

    def test_cross_boot_or_rev(self):
        self.issue()
        for stage, key, value in [('preflight', 'boot', NEW), ('boot', 'new_boot', OLD),
                                  ('preflight', 'revision', self.p['target_rev']),
                                  ('boot', 'revision', self.p['old_rev']),
                                  ('d01', 'remote_image', self.p['mtd_before']),
                                  ('d01', 'signer_sha', self.p['image_sha']),
                                  ('preflight', 'live_mtd12', self.p['image_sha'])]:
            with self.subTest(stage=stage, key=key):
                with patch.dict(self.obs[stage], {key: value}):
                    self.assertRaises(ValueError, self.verify, stage)

    def test_health_must_remain_on_first_boot(self):
        self.issue()
        receipt = r.digest(r.canon(self.verify('boot')))
        self.assertRaises(ValueError, self.verify, 'health')
        self.obs['health']['current_boot'] = OTHER
        self.assertRaises(ValueError, self.verify, 'health', receipt)
        self.obs['health']['new_boot'] = OTHER
        self.assertRaises(ValueError, self.verify, 'health', receipt)

    def test_stage_window_integrity(self):
        self.issue()
        for extras in [dict(window='other-run'), dict(manifest_sha='f'*64),
                       dict(unexpected=True), dict(now=NOW+dt.timedelta(hours=1))]:
            self.assertRaises(ValueError, self.verify, 'preflight', **extras)
        self.verify('boot')
        self.assertRaises(ValueError, r.verify, self.b, self.m, self.sha, WINDOW,
                          'preflight', self.ev, NOW)
        self.m.chmod(0o600)
        self.assertRaises(ValueError, self.verify, 'preflight')
        self.m.write_bytes(r.canon({'plan': self.p}))
        self.m.chmod(0o400)
        self.assertRaises(ValueError, self.verify, 'preflight')

    def test_cannot_skip_or_reorder(self):
        self.issue()
        h = r.digest(r.canon(self.verify('preflight')))
        self.assertRaises(ValueError, self.verify, 'boot', h)
        self.assertRaises(ValueError, self.verify, 'd01', '0'*64)
        self.assertRaises(ValueError, self.verify, 'preflight', h)

    def test_real_stock_size(self):
        with patch.object(r, 'MTD_SIZE', self.real_size):
            self.p = fixture(self.b)
            self.issue()
            self.obs['preflight']['live_mtd12'] = self.p['mtd_before']
            self.verify('preflight')
            (self.b/f'mtd12-rootfs-{TAG}.bin').write_bytes(b'short')
            self.assertRaises(ValueError, self.verify, 'preflight')

    def test_strict_input(self):
        for data in [r.canon(self.p)[:-2]+b',"window":"again"}',
                     r.canon(dict(self.p, extra='x')), r.canon(dict(self.p, old_boot=NEW)),
                     r.canon(dict(self.p, mtd_after='f'*64)), r.canon(dict(self.p, tag='../bad')),
                     r.canon(dict(self.p, target_rev=False)), b'[]', b'{']:
            self.assertRaises(ValueError, self.issue, data)
        for name, content in [('SUMMARY.txt', b'firmware=bad\n'), ('SUMMARY.txt', b'unknown=1\n'),
                              ('device-mtd-sha256.txt', b'mtd12 '+b'f'*64+b'\n')]:
            file = self.b/name
            data = file.read_bytes()
            file.write_bytes(data+content)
            self.assertRaises(ValueError, self.issue)
            file.write_bytes(data)

    def test_swapped_roles_and_altered_partitions(self):
        for a, b in [('image_sha', 'rollback_sha'), ('config_sha', 'overlay_sha'),
                     ('image_sha', 'mtd_before')]:
            with patch.dict(self.p, {a:self.p[b], b:self.p[a]}):
                self.assertRaises(ValueError, self.issue)
        self.p['previous_partitions']['mtd3'] = '1'*64
        self.assertRaises(ValueError, self.issue)

    def test_drift_after_sealing(self):
        self.issue()
        for name in ['image.bin', f'mtd12-rootfs-{TAG}.bin', f'config-backup-{TAG}.tar.gz',
                     'rootfs-pins/etc/rc.common', 'rollback.bin']:
            file = self.b/name
            old = file.read_bytes()
            file.write_bytes(b'x'+old[1:])
            self.assertRaises(ValueError, self.verify, 'preflight')
            file.write_bytes(old)
        (self.b/'image.bin').unlink()
        (self.b/'image.bin').symlink_to(self.plan)
        self.assertRaises(OSError, self.verify, 'preflight')

    def test_cli_without_device(self):
        p = fixture(self.b, dt.datetime.now(dt.timezone.utc))
        ph = put(self.b, 'plan', r.canon(p))
        with patch.object(sys, 'argv', ['rd02', 'issue', self.b.as_posix(), str(self.plan),
                                        ph, str(self.m)]), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(r.main(), 0)
        self.sha = r.digest(self.m.read_bytes())
        previous = self.verify('d01', now=dt.datetime.now(dt.timezone.utc))
        prior = r.digest(r.canon(previous))
        self.verify('boot', prior, now=dt.datetime.now(dt.timezone.utc))
        with patch.object(sys, 'argv', ['rd02', 'verify', str(self.b), str(self.m), self.sha,
                                        WINDOW, 'boot', str(self.ev), '--previous-sha', prior]), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(r.main(), 0)

    def test_history_never_eligible(self):
        rows = dict(WINDOW_STARTED_AT='fixture', NEW_BOOT=NEW, NEW_REV=self.p['target_rev'],
                    MTD12_CAPTURE_SHA=self.p['mtd_before'], MTD12_CAPTURE_SIZE=r.MTD_SIZE,
                    HEALTH_RC=0, NETGATE_RC=0)
        put(self.b, 'window-result.env', ''.join(f'{k}={v}\n' for k, v in rows.items()).encode())
        entries = ''.join(f'{r.digest(f.read_bytes())}  {f.name}\n' for f in self.b.iterdir() if f.is_file())
        put(self.b, 'WINDOW-MANIFEST-SHA256.txt', entries.encode())
        self.assertFalse(r.history(self.b)['eligible'])
        (self.b/'SUMMARY.txt').write_bytes(b'other')
        self.assertRaises(ValueError, r.history, self.b)


if __name__ == '__main__':
    unittest.main()
