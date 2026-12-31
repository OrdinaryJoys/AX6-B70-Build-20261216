#!/usr/bin/env python3
"""Typed, local-only AX6 stock pin compiler. Never invokes a window or a shell."""
import argparse
import datetime as dt
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import sys
import tarfile
import tempfile
import uuid

MTD_SIZE = 107216896
PEB_SIZE = 131072
STOCK_DUAL_SLOT_MTD_SIZE = 0x023C0000  # 37,486,592 B (35.75 MiB, 286 PEBs; S1-01 incompatible)
DEFAULT_BAD_PEBS = 1
DEFAULT_BAD_RESERVE_PEBS = 24
UBI_LAYOUT_PEBS = 2
WEB_PROVEN_ENVELOPE_BYTES = 54788096   # 52.25 MiB measured Web-flash ceiling (n=1, 5e44fdad)
HISTORICAL_REPORTED_FACTORY_BYTES = 52428800  # 50.00 MiB historical baseline (400 PEBs)
ALLOWED_LAYOUTS = ('merged', 'stock_dual_slot')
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


def verify_tar_gz(path, expected_sha=None, expected_size=None):
    """Verify symlink-free gzip/tar readability, CRC integrity, and non-empty members."""
    digest_hex = read(path, binary=True, size=expected_size)
    if expected_sha is not None:
        need(digest_hex == sha(expected_sha), 'tar.gz digest mismatch')
    raw = Path(path).read_bytes()
    need(len(raw) >= 18 and raw[:2] == b'\x1f\x8b', 'invalid gzip header')
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw), mode='rb') as gz:
            decompressed = gz.read()
    except (OSError, EOFError, ValueError) as exc:
        raise ValueError('corrupt or truncated gzip stream') from exc
    need(len(decompressed) > 0, 'empty gzip payload')
    members = []
    try:
        with tarfile.open(fileobj=io.BytesIO(decompressed), mode='r:') as tf:
            for member in tf.getmembers():
                need('..' not in Path(member.name).parts and not member.name.startswith('/'),
                     'unsafe tar member path')
                need(not member.issym() and not member.islnk() and not member.isdev(),
                     'unsafe tar member type')
                if member.isfile():
                    extracted = tf.extractfile(member)
                    need(extracted is not None, 'unreadable tar member')
                    payload = extracted.read()
                    need(len(payload) == member.size, 'truncated tar member')
                members.append(member.name)
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise ValueError('corrupt tar archive') from exc
    need(len(members) > 0, 'empty tar archive')
    return dict(sha256=digest_hex, compressed_bytes=len(raw),
                uncompressed_bytes=len(decompressed), members=len(members))


def evaluate_capacity(factory_bytes, reserved_total_pebs, *,
                      mtd_size=MTD_SIZE, layout='merged',
                      peb_size=PEB_SIZE, bad_pebs=DEFAULT_BAD_PEBS,
                      reserve_pebs=DEFAULT_BAD_RESERVE_PEBS,
                      web_envelope_bytes=WEB_PROVEN_ENVELOPE_BYTES):
    """OP-01 / R14.5 capacity and UBI PEB layout model (preserves S1-01)."""
    need(layout in ALLOWED_LAYOUTS, 'unknown layout')
    for value in (factory_bytes, reserved_total_pebs, mtd_size, peb_size, web_envelope_bytes):
        need(type(value) is int and value > 0, 'invalid positive integer')
    for value in (bad_pebs, reserve_pebs):
        need(type(value) is int and value >= 0, 'invalid non-negative integer')
    need(factory_bytes % peb_size == 0, 'factory size not PEB aligned')
    need(mtd_size % peb_size == 0, 'mtd size not PEB aligned')
    if layout == 'merged':
        need(mtd_size == MTD_SIZE, 'merged layout requires 102.25 MiB mtd12')
    else:
        need(mtd_size == STOCK_DUAL_SLOT_MTD_SIZE, 'stock_dual_slot requires 35.75 MiB slot')

    total_pebs = mtd_size // peb_size
    usable_pebs = total_pebs - bad_pebs - reserve_pebs
    image_pebs = factory_bytes // peb_size
    fits_partition = (usable_pebs > 0) and (reserved_total_pebs <= usable_pebs) and (image_pebs <= total_pebs)
    stock_usable_pebs = (STOCK_DUAL_SLOT_MTD_SIZE // peb_size) - bad_pebs - reserve_pebs
    fits_stock_slot = (reserved_total_pebs <= stock_usable_pebs) and (image_pebs <= (STOCK_DUAL_SLOT_MTD_SIZE // peb_size))

    if not fits_partition:
        web_class = 'OVER_PARTITION'
    elif factory_bytes <= web_envelope_bytes:
        web_class = 'PROVEN_SIZE_CLASS'
    else:
        web_class = 'UNPROVEN_OVERSIZE'

    # S1-01 invariant: merged single-rootfs image cannot be admitted on stock dual-slot.
    admissible = (layout == 'merged') and fits_partition
    return dict(
        schema='rd02-capacity-v1',
        layout=layout,
        admissible=admissible,
        mtd_size_bytes=mtd_size,
        peb_size_bytes=peb_size,
        total_pebs=total_pebs,
        bad_pebs=bad_pebs,
        reserve_pebs=reserve_pebs,
        usable_pebs=usable_pebs,
        factory_bytes=factory_bytes,
        image_pebs=image_pebs,
        reserved_total_pebs=reserved_total_pebs,
        free_pebs=usable_pebs - reserved_total_pebs,
        fits_partition=fits_partition,
        fits_stock_slot=fits_stock_slot,
        web_proven_envelope_bytes=web_envelope_bytes,
        web_headroom_bytes=web_envelope_bytes - factory_bytes,
        historical_reported_factory_bytes=HISTORICAL_REPORTED_FACTORY_BYTES,
        factory_vs_historical_delta_bytes=factory_bytes - HISTORICAL_REPORTED_FACTORY_BYTES,
        web_recovery_class=web_class,
        recovery_label_allowed=(admissible and web_class == 'PROVEN_SIZE_CLASS'),
    )


def verify_replicas(primary_dir, replica_dir, tag):
    """Cross-verify two independent local backup directories including gzip/tar CRC."""
    p_dir = Path(primary_dir).resolve(strict=True)
    r_dir = Path(replica_dir).resolve(strict=True)
    need(p_dir.is_dir() and r_dir.is_dir() and p_dir != r_dir, 'replicas must be distinct directories')
    need(not p_dir.is_relative_to(r_dir) and not r_dir.is_relative_to(p_dir), 'overlapping replica directories')
    match(tag, '[0-9]{8}[a-z]?')
    dt.datetime.strptime(tag[:8], '%Y%m%d')

    s_p = read(p_dir / 'SUMMARY.txt')
    s_r = read(r_dir / 'SUMMARY.txt')
    need(s_p == s_r, 'replica SUMMARY mismatch')
    meta = summary(s_p)

    d_p = read(p_dir / 'device-mtd-sha256.txt')
    d_r = read(r_dir / 'device-mtd-sha256.txt')
    need(d_p == d_r, 'replica partition table mismatch')
    parts = partitions(d_p)
    need(parts['mtd12'] == meta['mtd12_raw_sha'], 'mtd12 hash mismatch in summary')

    mtd_name = f'mtd12-rootfs-{tag}.bin'
    mtd_p = read(p_dir / mtd_name, True, MTD_SIZE)
    mtd_r = read(r_dir / mtd_name, True, MTD_SIZE)
    need(mtd_p == mtd_r == parts['mtd12'], 'replica mtd12 capture mismatch')

    ov_name = f'overlay-upper-{tag}.tar.gz'
    cf_name = f'config-backup-{tag}.tar.gz'
    ov_p = verify_tar_gz(p_dir / ov_name, expected_size=int(meta['overlay_bytes']))
    ov_r = verify_tar_gz(r_dir / ov_name, expected_sha=ov_p['sha256'], expected_size=int(meta['overlay_bytes']))
    cf_p = verify_tar_gz(p_dir / cf_name, expected_size=int(meta['config_backup_bytes']))
    cf_r = verify_tar_gz(r_dir / cf_name, expected_sha=cf_p['sha256'], expected_size=int(meta['config_backup_bytes']))
    need(ov_p == ov_r and cf_p == cf_r, 'replica archive mismatch')
    return dict(
        schema='rd02-replicas-v1',
        tag=tag,
        mtd12_sha256=mtd_p,
        mtd12_bytes=MTD_SIZE,
        overlay=ov_p,
        config=cf_p,
        replicas_verified=2,
        independent_paths=True,
    )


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
    cap = sub.add_parser('capacity')
    cap.add_argument('--format-verification', type=Path)
    cap.add_argument('--factory-bytes', type=int)
    cap.add_argument('--reserved-pebs', type=int)
    cap.add_argument('--layout', default='merged')
    cap.add_argument('--require-web-proven', action='store_true')
    cap.add_argument('--output', type=Path)
    rep = sub.add_parser('verify-replicas')
    rep.add_argument('primary', type=Path)
    rep.add_argument('replica', type=Path)
    rep.add_argument('tag')
    args = parser.parse_args()
    now = dt.datetime.now(dt.timezone.utc)
    try:
        if args.action == 'history':
            print(canon(history(args.bundle)).decode().strip())
            return 3
        if args.action == 'capacity':
            if args.format_verification is not None:
                fv = strict_json(read(args.format_verification))
                ubi = fv['factory_ubi']
                factory_bytes = ubi['bytes']
                reserved_pebs = ubi['reserved_total_pebs']
            else:
                factory_bytes = args.factory_bytes
                reserved_pebs = args.reserved_pebs
            mtd_size = MTD_SIZE if args.layout == 'merged' else (
                STOCK_DUAL_SLOT_MTD_SIZE if args.layout == 'stock_dual_slot' else 0
            )
            result = evaluate_capacity(factory_bytes, reserved_pebs,
                                       mtd_size=mtd_size, layout=args.layout)
            if args.output is not None:
                args.output.parent.mkdir(parents=True, exist_ok=True)
                args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
            need(result['admissible'], 'capacity not admissible for layout')
            if args.require_web_proven:
                need(result['recovery_label_allowed'], 'not inside Web-proven envelope')
        elif args.action == 'verify-replicas':
            result = verify_replicas(args.primary, args.replica, args.tag)
        elif args.action == 'issue':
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
