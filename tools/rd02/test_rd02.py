import contextlib
import datetime as dt
import gzip
import io
import json
from pathlib import Path
import shutil
import stat
import sys
import tarfile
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


def make_tar_gz(members):
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode='wb', mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode='w:') as tf:
            for name, payload in members.items():
                info = tarfile.TarInfo(name=name)
                info.size = len(payload)
                info.mode = 0o600
                tf.addfile(info, io.BytesIO(payload))
    return buf.getvalue()


class TestCapacityAndReplicas(unittest.TestCase):
    def test_op01_merged_vs_historical_vs_stock_dual_slot(self):
        # Current R13 factory.ubi: 54,525,952 B (416 PEBs image, 441 reserved PEBs)
        cur = r.evaluate_capacity(54525952, 441)
        self.assertTrue(cur['admissible'])
        self.assertTrue(cur['fits_partition'])
        self.assertFalse(cur['fits_stock_slot'])
        self.assertEqual(cur['web_recovery_class'], 'PROVEN_SIZE_CLASS')
        self.assertTrue(cur['recovery_label_allowed'])
        self.assertEqual(cur['web_headroom_bytes'], 262144)
        self.assertEqual(cur['factory_vs_historical_delta_bytes'], 2097152)
        self.assertEqual((cur['total_pebs'], cur['usable_pebs'], cur['free_pebs']), (818, 793, 352))

        # Unproven oversize (59 MiB = 472 PEBs, 497 reserved PEBs)
        over = r.evaluate_capacity(472 * r.PEB_SIZE, 497)
        self.assertTrue(over['admissible'])
        self.assertEqual(over['web_recovery_class'], 'UNPROVEN_OVERSIZE')
        self.assertFalse(over['recovery_label_allowed'])

        # Over-partition (800 reserved PEBs > 793 usable PEBs)
        too_big = r.evaluate_capacity(416 * r.PEB_SIZE, 800)
        self.assertFalse(too_big['admissible'])
        self.assertEqual(too_big['web_recovery_class'], 'OVER_PARTITION')

        # Stock dual-slot 35.75 MiB (286 PEBs) MUST be rejected (S1-01 preserved)
        dual = r.evaluate_capacity(54525952, 441, mtd_size=r.STOCK_DUAL_SLOT_MTD_SIZE,
                                   layout='stock_dual_slot')
        self.assertFalse(dual['admissible'])
        self.assertFalse(dual['fits_partition'])
        self.assertFalse(dual['fits_stock_slot'])

    def test_capacity_rejects_unknown_layout_and_bad_geometry(self):
        with self.assertRaisesRegex(ValueError, 'unknown layout'):
            r.evaluate_capacity(54525952, 441, layout='unknown_slot')
        with self.assertRaisesRegex(ValueError, 'PEB aligned'):
            r.evaluate_capacity(54525953, 441)
        for bad in (0, -1, False):
            with self.assertRaises(ValueError):
                r.evaluate_capacity(bad, 441)

    def test_tar_gz_crc_truncation_empty_and_unsafe_paths(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as tmp:
            root = Path(tmp).resolve()
            good = root / 'good.tar.gz'
            good.write_bytes(make_tar_gz({'etc/config/network': b'config interface lan\n'}))
            info = r.verify_tar_gz(good, expected_sha=r.digest(good.read_bytes()),
                                   expected_size=good.stat().st_size)
            self.assertEqual(info['members'], 1)

            # Corrupt CRC byte in gzip trailer
            bad_crc = root / 'bad-crc.tar.gz'
            raw = bytearray(good.read_bytes())
            raw[-5] ^= 0xFF
            bad_crc.write_bytes(bytes(raw))
            with self.assertRaisesRegex(ValueError, 'corrupt|truncated'):
                r.verify_tar_gz(bad_crc)

            # Truncated gzip
            trunc = root / 'trunc.tar.gz'
            trunc.write_bytes(good.read_bytes()[:-10])
            with self.assertRaisesRegex(ValueError, 'corrupt|truncated'):
                r.verify_tar_gz(trunc)

            # Empty read (0-byte file)
            empty = root / 'empty.tar.gz'
            empty.write_bytes(b'')
            with self.assertRaisesRegex(ValueError, 'invalid file'):
                r.verify_tar_gz(empty)

            # Empty tar (0 members)
            empty_tar = root / 'empty-tar.tar.gz'
            empty_tar.write_bytes(make_tar_gz({}))
            with self.assertRaisesRegex(ValueError, 'empty tar'):
                r.verify_tar_gz(empty_tar)

            # Path traversal member
            trav = root / 'trav.tar.gz'
            trav.write_bytes(make_tar_gz({'../etc/shadow': b'x'}))
            with self.assertRaisesRegex(ValueError, 'unsafe tar member'):
                r.verify_tar_gz(trav)

    def test_dual_independent_replicas_and_capacity_cli(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as tmp, patch.object(r, 'MTD_SIZE', 1024):
            root = Path(tmp).resolve()
            p1, p2 = root / 'replica-a', root / 'replica-b'
            p1.mkdir()
            fixture(p1)
            # Replace synthetic fake-ov/fake-cf with real gzip tarballs and update SUMMARY
            ov = make_tar_gz({'upper/etc/config/wireless': b'wifi\n'})
            cf = make_tar_gz({'etc/config/network': b'net\n'})
            (p1 / f'overlay-upper-{TAG}.tar.gz').write_bytes(ov)
            (p1 / f'config-backup-{TAG}.tar.gz').write_bytes(cf)
            s_text = (p1 / 'SUMMARY.txt').read_text()
            s_text = s_text.replace('overlay_bytes=7\n', f'overlay_bytes={len(ov)}\n')
            s_text = s_text.replace('config_backup_bytes=7\n', f'config_backup_bytes={len(cf)}\n')
            (p1 / 'SUMMARY.txt').write_text(s_text)
            shutil.copytree(p1, p2)

            res = r.verify_replicas(p1, p2, TAG)
            self.assertEqual(res['replicas_verified'], 2)
            self.assertTrue(res['independent_paths'])

            # Same directory alias must fail
            with self.assertRaisesRegex(ValueError, 'distinct directories'):
                r.verify_replicas(p1, p1, TAG)

            # 1-byte drift in replica B must fail
            raw = bytearray((p2 / f'config-backup-{TAG}.tar.gz').read_bytes())
            raw[-1] ^= 0x01
            (p2 / f'config-backup-{TAG}.tar.gz').write_bytes(bytes(raw))
            with self.assertRaises(ValueError):
                r.verify_replicas(p1, p2, TAG)

        # CLI capacity check against synthetic FORMAT-VERIFICATION.json
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as tmp:
            root = Path(tmp).resolve()
            fv = root / 'FORMAT-VERIFICATION.json'
            fv.write_text(json.dumps({
                'factory_ubi': {'bytes': 54525952, 'reserved_total_pebs': 441}
            }) + '\n')
            out = root / 'cap.json'
            with patch.object(sys, 'argv', [
                'rd02', 'capacity', '--format-verification', str(fv),
                '--require-web-proven', '--output', str(out),
            ]), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(r.main(), 0)
            self.assertEqual(json.loads(out.read_text())['web_recovery_class'], 'PROVEN_SIZE_CLASS')

            # Stock dual-slot layout via CLI must exit non-zero
            with patch.object(sys, 'argv', [
                'rd02', 'capacity', '--format-verification', str(fv),
                '--layout', 'stock_dual_slot',
            ]), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(r.main(), 1)


if __name__ == '__main__':
    unittest.main()
