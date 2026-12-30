#!/usr/bin/env python3
"""Typed, local-only AX6 stock pin compiler. Never invokes a window or a shell."""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import uuid

MTD_SIZE = 107216896
ROOT = {
    'RCCOMMON': 'etc/rc.common',
    'OPENCLASH': 'etc/init.d/openclash',
    'DNSMASQ': 'etc/init.d/dnsmasq',
    'CUSTOM_FW': 'etc/openclash/custom/openclash_custom_firewall_rules.sh',
}
STAGES = ('preflight', 'd01', 'boot', 'health')
SUMMARY = set('backup_at firmware kernel snapshot_boot_id partitions config_backup_bytes '
              'overlay_bytes mtd12_raw_bytes mtd12_raw_sha refresh_note'.split())
FIELDS = set('window tag opens expires old_boot old_rev target_rev kernel image_sha '
             'rollback_sha webproven_sha signer_sha signer_fp rootfs mtd_before '
             'mtd_after overlay_sha config_sha previous_partitions'.split())


def need(ok, message='identity mismatch'):
    if not ok:
        raise ValueError(message)


def match(s, pattern):
    need(type(s) is str and re.fullmatch(pattern, s), 'invalid field format')
    return s


def sha(s):
    return match(s, '[a-f0-9]{64}')


def boot(s):
    need(type(s) is str and str(uuid.UUID(s)) == s and uuid.UUID(s).int != 0, 'invalid boot')
    return s


def stamp(s):
    match(s, r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ')
    return dt.datetime.strptime(s, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=dt.timezone.utc)


def exact(v, keys):
    need(type(v) is dict and set(v) == set(keys), 'missing or unknown fields')


def unique(pairs):
    out = dict(pairs)
    need(len(out) == len(pairs), 'duplicate field')
    return out


def canon(obj):
    return (json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def strict_json(raw):
    return json.loads(raw.decode('ascii'), object_pairs_hook=unique,
                      parse_constant=lambda _: need(False, 'invalid number'))


def read(path, binary=False, size=None, sealed=False):
    """Walk without following symlinks. Reject pipes, aliases and concurrent changes."""
    parts = Path(path).absolute().parts
    need('..' not in parts and len(parts) >= 2)
    fd = os.open(parts[0], os.O_RDONLY | os.O_DIRECTORY)
    try:
        for i, name in enumerate(parts[1:], 1):
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            sub = os.open(name, flags | (os.O_DIRECTORY if i < len(parts)-1 else 0), dir_fd=fd)
            os.close(fd)
            fd = sub
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size > 0,
             'invalid file')
        need(not sealed or not (info.st_mode & 0o222), 'mutable manifest')
        need(size is None or info.st_size == size, 'size mismatch')
        need(info.st_size <= (512*1024**2 if binary else 65536), 'oversize')
        h = hashlib.sha256()
        data = bytearray()
        left = info.st_size
        while left:
            buf = os.read(fd, min(left, 1024*1024))
            need(buf, 'short read')
            h.update(buf)
            left -= len(buf)
            if not binary:
                data.extend(buf)
        after = os.fstat(fd)
        need(info.st_mtime_ns == after.st_mtime_ns and info.st_ctime_ns == after.st_ctime_ns
             and info.st_size == after.st_size and not os.read(fd, 1), 'file changed')
        return h.hexdigest() if binary else bytes(data)
    finally:
        os.close(fd)


def lines(raw):
    need(raw.endswith(b'\n') and b'\r' not in raw and b'\x00' not in raw, 'invalid metadata')
    return raw[:-1].decode('ascii').split('\n')


def fields(raw, allowed):
    pairs = []
    for line in lines(raw):
        k, sep, v = line.partition('=')
        need(sep and v)
        pairs.append((k, v))
    s = unique(pairs)
    exact(s, allowed)
    return s


def summary(raw):
    s = fields(raw, SUMMARY)
    need(s['partitions'] == '14' and s['mtd12_raw_bytes'] == str(MTD_SIZE), 'wrong layout')
    for k in ['overlay_bytes', 'config_backup_bytes']:
        match(s[k], '[1-9][0-9]{0,8}')
    sha(s['mtd12_raw_sha'])
    boot(s['snapshot_boot_id'])
    stamp(s['backup_at'])
    return s


def partitions(raw):
    pairs = []
    for row in lines(raw):
        k, _, v = row.partition(' ')
        pairs.append((k, sha(v)))
    out = unique(pairs)
    exact(out, ['mtd%d' % i for i in range(14)])
    return out


def history(window):
    """Read only the four legacy metadata files. Never open a backup, a key or a log."""
    b = Path(window)
    rows = []
    for row in lines(read(b/'WINDOW-MANIFEST-SHA256.txt')):
        h, sep, name = row.partition('  ')
        need(sep and name)
        rows.append((name, sha(h)))
    index = unique(rows)
    data = {}
    for name in ('SUMMARY.txt', 'window-result.env', 'device-mtd-sha256.txt'):
        data[name] = read(b/name)
        need(index[name] == digest(data[name]), 'historical metadata changed')
    s = summary(data['SUMMARY.txt'])
    d = partitions(data['device-mtd-sha256.txt'])
    result = fields(data['window-result.env'],
                    'WINDOW_STARTED_AT NEW_BOOT NEW_REV MTD12_CAPTURE_SHA MTD12_CAPTURE_SIZE HEALTH_RC NETGATE_RC'.split())
    need(boot(result['NEW_BOOT']) != s['snapshot_boot_id'])
    need(match(result['NEW_REV'], 'r[0-9]+-[a-f0-9]{7,40}') != s['firmware'])
    need(s['mtd12_raw_sha'] == result['MTD12_CAPTURE_SHA'] == d['mtd12'])
    need(result['MTD12_CAPTURE_SIZE'] == str(MTD_SIZE))
    captures = [k for k in index if re.fullmatch(r'mtd12-rootfs-[0-9]{8}[a-z]?\.bin', k)]
    need(len(captures) == 1 and index[captures[0]] == d['mtd12'])
    tag = captures[0].split('-')[-1].split('.')[0]
    need(f'overlay-upper-{tag}.tar.gz' in index and f'config-backup-{tag}.tar.gz' in index)
    return dict(scope='historical_metadata_only', matching_metadata=True,
                partitions=len(d), artifacts_verified=False, eligible=False)


def build(bundle, plan, now):
    exact(plan, FIELDS)
    p = plan
    match(p['window'], '[a-zA-Z0-9][a-zA-Z0-9_-]{7,62}')
    match(p['tag'], '[0-9]{8}[a-z]?')
    match(p['kernel'], r'[0-9]+\.[0-9]+\.[0-9]+')
    for k in ['old_rev', 'target_rev']:
        match(p[k], 'r[0-9]+-[a-f0-9]{7,40}')
    need(p['old_rev'] != p['target_rev'], 'same revision requires separate policy')
    dt.datetime.strptime(p['tag'][:8], '%Y%m%d')
    boot(p['old_boot'])
    match(p['signer_fp'], '[a-f0-9]{16}')
    exact(p['rootfs'], ROOT)
    hashes = [sha(p[k]) for k in FIELDS if k.endswith('_sha')]
    hashes += [sha(x) for x in p['rootfs'].values()] + [sha(p['mtd_before'])]
    need(len(set(hashes)) == len(hashes), 'different roles share digest')
    b = Path(bundle)
    raw = read(b/'SUMMARY.txt')
    s = summary(raw)
    d = partitions(read(b/'device-mtd-sha256.txt'))
    need(stamp(p['opens']) <= stamp(s['backup_at']) <= now < stamp(p['expires']), 'outside window')
    exact(p['previous_partitions'], d)
    for key, value in p['previous_partitions'].items():
        sha(value)
        need(key == 'mtd12' or value == d[key], 'other partition changed')
    need(s['firmware'] == p['old_rev'] and s['snapshot_boot_id'] == p['old_boot']
         and s['kernel'] == p['kernel'], 'backup identity mismatch')
    need(p['mtd_before'] == p['mtd_after'] == d['mtd12'] == s['mtd12_raw_sha'],
         'partition drift')
    tag = p['tag']
    files = [
        ('image.bin', 'image_sha', None),
        ('rollback.bin', 'rollback_sha', None),
        ('webproven.bin', 'webproven_sha', None),
        (f'mtd12-rootfs-{tag}.bin', 'mtd_before', MTD_SIZE),
        (f'overlay-upper-{tag}.tar.gz', 'overlay_sha', int(s['overlay_bytes'])),
        (f'config-backup-{tag}.tar.gz', 'config_sha', int(s['config_backup_bytes'])),
    ]
    for name, role, n in files:
        need(read(b/name, True, n) == p[role], 'artifact digest mismatch')
    for name, rel in ROOT.items():
        need(read(b/'rootfs-pins'/rel, True) == p['rootfs'][name], 'rootfs mismatch')
    return dict(schema='rd02-stock-v1', plan=p, partitions=d, backup_at=s['backup_at'],
                summary_sha=digest(raw), mtd12_bytes=MTD_SIZE,
                overlay_bytes=int(s['overlay_bytes']), config_bytes=int(s['config_backup_bytes']))


def publish(dest, data):
    dest = Path(dest)
    fd, tmp = tempfile.mkstemp(dir=dest.parent)
    try:
        with os.fdopen(fd, 'wb') as out:
            out.write(data)
            out.flush()
            os.fchmod(out.fileno(), 0o400)
            os.fsync(out.fileno())
        os.link(tmp, dest)
    finally:
        os.unlink(tmp)
    fd = os.open(dest.parent, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def issue(bundle, plan_file, plan_sha, dest, now):
    data = read(plan_file)
    need(digest(data) == sha(plan_sha), 'plan changed')
    encoded = canon(build(bundle, strict_json(data), now))
    publish(dest, encoded)
    return digest(encoded)


def verify(bundle, manifest, expected_sha, window, stage, evidence, now, previous=None):
    raw = read(manifest, sealed=True)
    need(digest(raw) == sha(expected_sha), 'manifest changed')
    m = strict_json(raw)
    p = m['plan']
    need(p['window'] == window and stage in STAGES, 'wrong window or stage')
    need(canon(build(bundle, p, now)) == raw, 'bundle changed')
    ev = strict_json(read(evidence))
    exact(ev, ['window', 'manifest_sha', 'stage', 'observed'])
    need(ev['window'] == window and ev['manifest_sha'] == expected_sha and ev['stage'] == stage)
    v = ev['observed']
    new = None
    if stage in ('boot', 'health'):
        new = boot(v['new_boot'])
        need(new != p['old_boot'], 'old boot observed')
    signer = dict(EXPECT_KEY_FP=p['signer_fp'], EXPECT_KEY_SHA=p['signer_sha'])
    startup = dict(OLD_BOOT=p['old_boot'], EXPECT_REV=p['target_rev'], NEW_BOOT=new)
    expected = {
        'preflight': dict(boot=p['old_boot'], revision=p['old_rev'], live_mtd12=p['mtd_before']),
        'd01': dict(boot=p['old_boot'], revision=p['old_rev'], remote_image=p['image_sha'],
                    signer_sha=p['signer_sha'], signer_fp=p['signer_fp']),
        'boot': dict(new_boot=new, revision=p['target_rev']),
        'health': dict(new_boot=new, current_boot=new, revision=p['target_rev'],
                       rootfs=p['rootfs'], signer_sha=p['signer_sha'], signer_fp=p['signer_fp']),
    }
    pins = {
        'preflight': dict(EXPECT_B65_BOOT=p['old_boot'], EXPECT_B65_REV=p['old_rev'],
                          B83_REV=p['target_rev'], EXPECT_SHA=p['image_sha'], MTD12_SHA=p['mtd_before'],
                          ROLLBACK_SHA=p['rollback_sha'], WEBPROVEN_SHA=p['webproven_sha']),
        'd01': dict(EXPECT_IMAGE_SHA=p['image_sha'], **signer),
        'boot': startup,
        'health': {**startup, **signer, **{'EXPECT_'+k: val for k, val in p['rootfs'].items()}},
    }
    need(canon(v) == canon(expected[stage]), 'observed identity mismatch')
    # The caller pins the prior successful receipt independently. The boot
    # receipt fixes the first new boot even if BOTH health IDs are replaced.
    prev = None
    for phase in STAGES:
        receipt = dict(window=window, stage=phase, manifest_sha=expected_sha,
                       previous_sha=prev, pins=pins[phase])
        if phase == stage:
            need((prev is None and previous is None) or (prev is not None and sha(previous) == prev),
                 'missing or wrong predecessor')
            return receipt
        prev = digest(canon(receipt))
    raise ValueError('invalid phase')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    make = sub.add_parser('issue')
    for arg in ['bundle', 'plan', 'plan_sha', 'output']:
        make.add_argument(arg)
    check = sub.add_parser('verify')
    for arg in ['bundle', 'manifest', 'manifest_sha', 'window', 'stage', 'observations']:
        check.add_argument(arg)
    check.add_argument('--previous-sha')
    sub.add_parser('history').add_argument('bundle')
    args = parser.parse_args()
    now = dt.datetime.now(dt.timezone.utc)
    try:
        if args.action == 'history':
            print(canon(history(args.bundle)).decode().strip())
            return 3
        if args.action == 'issue':
            result = {'manifest_sha': issue(args.bundle, args.plan, args.plan_sha, args.output, now)}
        else:
            result = verify(args.bundle, args.manifest, args.manifest_sha, args.window,
                            args.stage, args.observations, now, args.previous_sha)
        print(canon(result).decode().strip())
        return 0
    except (OSError, TypeError, ValueError, KeyError, AttributeError, RecursionError, OverflowError):
        print('RD-02 rejected input, identity, stage or storage', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
