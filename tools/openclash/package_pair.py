"""Build an unsigned, fixed-inventory IPK pair from two reviewed ROM payloads.

Never use a live overlay as input. Sign plan with the release usign key only
after independent review. The signing key must never be copied to a device.
"""
import argparse
import gzip
import hashlib
import io
from pathlib import Path
import re
import tarfile

PKG = 'luci-app-openclash'
PATHS = (Path(__file__).parent / 'b84b.paths').read_text().splitlines()
INIT = '/etc/init.d/openclash'
FIRST_BOOT = '/etc/uci-defaults/luci-openclash'
SHARE = '/usr/share/openclash/'
GUARDS = {INIT, *(SHARE + 'openclash' + tail + '.sh' for tail in (
    '', '_ps', '_update', '_watchdog', '_history_get', '_core', '_chnroute', '_lgbm', '_geo', '_debug'))}
LOCK = {k: v for v, k in (line.split() for line in
        (Path(__file__).parent / 'guards.sha256').read_text().splitlines())}
DEPS = 'libc, dnsmasq-full, bash, curl, ca-bundle, ip-full, ruby, ruby-yaml, kmod-tun, unzip'


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def archive(files):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode='w', format=tarfile.GNU_FORMAT) as tar:
        dirs = {str(parent) for name in files for parent in Path(name).parents if str(parent) != '/'}
        for name in sorted(dirs):
            info = tarfile.TarInfo('.' + name + '/')
            info.type = tarfile.DIRTYPE
            info.mtime = 1
            info.mode = 0o755
            tar.addfile(info)
        for name, (mode, body) in sorted(files.items()):
            info = tarfile.TarInfo('.' + name)
            info.size = len(body)
            info.mode = mode
            info.mtime = 1
            tar.addfile(info, io.BytesIO(body))
    return gzip.compress(output.getvalue(), mtime=0)


def payload(root):
    require(root.is_dir() and not root.is_symlink(), 'payload root')
    paths = []
    for item in root.rglob('*'):
        require(not item.is_symlink(), 'links not supported')
        if not item.is_dir():
            require(item.is_file() and item.stat().st_nlink == 1, 'non-regular payload')
            paths.append('/' + str(item.relative_to(root)))
    require(len(PATHS) == 200 and sorted(paths) == PATHS, 'inventory drift')
    require(len(LOCK) == 14 and GUARDS <= set(LOCK) <= set(PATHS), 'guard inventory')
    result = {}
    for name in PATHS:
        require(re.fullmatch(r'/[a-zA-Z0-9_./+@-]+', name) and '..' not in name, 'unsafe path')
        path = root / name[1:]
        mode = path.stat().st_mode & 0o7777
        require(mode in (0o644, 0o755), 'unexpected payload mode ' + name)
        body = path.read_bytes()
        if name.endswith(('.sh', '.lua', '.js', '.htm')) or name == INIT:
            for line in body.splitlines():
                if line.lstrip().startswith((b'#', b'--', b'//')):
                    continue
                require(b'/var/lock/opkg.lock' not in line and b'/lib/apk/db/lock' not in line,
                        'package lock reference ' + name)
        if name in GUARDS:
            require(mode == 0o755 and body, 'invalid guarded entry ' + name)
        if name in LOCK:
            require(digest(body) == LOCK[name], 'guard digest ' + name)
        if name == FIRST_BOOT:
            # An upgrade must never schedule the upstream first-boot reset.
            body = b'#!/bin/sh\nexit 0\n'
        result[name] = (mode, body)
    require(b'ax6_plugin_gate' in result[INIT][1] and
            b'ax6_job_confirm' in result[INIT][1] and
            b'ax6_job_recover' in result[SHARE + 'openclash_ps.sh'][1] and
            b'exec /usr/libexec/ax6-openclash-transaction apply' in result[SHARE + 'openclash_update.sh'][1],
            'missing R5 runtime')
    return result


def ipk(files, version):
    size = sum(len(body) for _, body in files.values())
    require(size < 48 * 1024**2, 'payload ceiling')
    control = (f'Package: {PKG}\nVersion: {version}\nArchitecture: all\nDepends: {DEPS}\n'
               f'Provides: {PKG}-any\nInstalled-Size: {size}\n'
               'Description: AX6 reviewed OpenClash package\n').encode()
    # No preinst, postinst, prerm, postrm or arbitrary maintainer payload.
    return archive({'/debian-binary': (0o644, b'2.0\n'),
                    '/control.tar.gz': (0o644, archive({'/control': (0o644, control)})),
                    '/data.tar.gz': (0o644, archive(files))})


def build(old, new, before, after, output):
    def version(s):
        require(re.fullmatch(r'[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,5}', s), 'version')
        return tuple(map(int, s.split('.')))
    require(version(before) < version(after), 'forward version required')
    a, b = payload(old), payload(new)
    require(all(a[n] == b[n] for n in GUARDS), 'guard change needs firmware review')
    first, second = ipk(a, before), ipk(b, after)
    size = sum(max(len(a[k][1]), len(b[k][1])) for k in PATHS)
    rows = [f'AX6-IPK-NONROOT-2 {before} {after} {digest(first)} {digest(second)} {size}']
    for name in PATHS:
        mode, left = a[name]
        require(mode == b[name][0], 'mode change requires review')
        kind = 'keep' if name.startswith('/etc/') and name != INIT else 'check'
        rows.append(f'{kind} {mode:o} {digest(left)} {digest(b[name][1])} {name}')
    output.mkdir(mode=0o700, exist_ok=False)
    (output / 'old.ipk').write_bytes(first)
    (output / 'new.ipk').write_bytes(second)
    (output / 'plan').write_text('\n'.join(rows) + '\n')


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('old', type=Path)
    ap.add_argument('new', type=Path)
    ap.add_argument('before')
    ap.add_argument('after')
    ap.add_argument('output', type=Path)
    build(**vars(ap.parse_args()))
