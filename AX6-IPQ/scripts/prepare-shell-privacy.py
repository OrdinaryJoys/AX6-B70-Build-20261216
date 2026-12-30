# SPDX-License-Identifier: GPL-2.0-only
"""Pin the history policy of the selected BusyBox and Bash in a build tree only."""

import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile

INPUT = Path(__file__).resolve().parents[1] / 'package-patches/shell'
BB = 'package/utils/busybox/'
BASH = 'feeds/packages/utils/bash/'
PATCH = '902-ax6-interactive-session-only.patch'
REVISIONS = {BB + 'Makefile': 3, BASH + 'Makefile': 4}
DEFAULTS = BB + 'Config-defaults.in'
PROFILE = BB + 'files/busybox-history-file.sh'
TARGET = BASH + 'patches/' + PATCH
SWITCHES = ('FEATURE_EDITING_SAVEHISTORY', 'FEATURE_EDITING_SAVE_ON_EXIT')


def require(ok, what):
    if not ok:
        raise ValueError('unconfirmed shell policy: ' + what)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def regular(path):
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and 0 < st.st_size <= 2097152,
            path.name)
    return path.read_bytes()


def replace(data, old, new):
    require(data.count(old) == 1, 'context')
    return data.replace(old, new)


def update(key, raw):
    if key in REVISIONS:
        version = REVISIONS[key]
        return replace(raw, f'PKG_RELEASE:={version}\n'.encode(), f'PKG_RELEASE:={version+1}\n'.encode())
    if key == DEFAULTS:
        for name in SWITCHES:
            old = f'config BUSYBOX_DEFAULT_{name}\n\tbool\n\tdefault y\n'.encode()
            raw = replace(raw, old, old[:-2] + b'n\n')
        return raw
    if key == PROFILE:
        return b"""# AX6 interactive sessions keep history in memory only.
case "$-" in
    *i*) export HISTFILE='' ;;
esac
"""
    require(key == TARGET and raw is None, 'patch path')
    return regular(INPUT / PATCH)


def publish(path, data, mode):
    fd, temp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            os.fchmod(fd, mode)
        os.replace(temp, path)
    finally:
        Path(temp).unlink(missing_ok=True)


def options(raw, prefix):
    lines = raw.decode('utf-8').splitlines()
    for key, state in [('FEATURE_EDITING', True), ('ASH', True), ('DEVMEM', False),
                       *((option, False) for option in SWITCHES)]:
        name = 'CONFIG_' + prefix + key
        found = [s for s in lines if s.startswith((name + '=', '# ' + name + ' '))]
        require(found == [name + '=y' if state else '# ' + name + ' is not set'], name)


def verify(build, phase):
    require(phase in ('apply', 'staged', 'configured', 'built'), 'phase')
    base = Path(build).resolve(strict=True)
    require(base != Path('/') and base.is_dir(), 'build directory')
    lock = json.loads(regular(INPUT / 'inputs.json'))
    require(set(lock['files']) == set(REVISIONS) | {DEFAULTS, PROFILE, TARGET}, 'path set')
    require(digest(regular(INPUT / PATCH)) == lock['files'][TARGET][1], 'patch input')
    changes = []
    for name, (before, after) in lock['files'].items():
        path = base / name
        require(path.resolve() == path and path.parent.is_dir(), name)
        try:
            data = regular(path)
        except FileNotFoundError:
            require(name == TARGET, name)
            data = None
        code = digest(data) if data is not None else None
        if code != after:
            require(phase == 'apply' and code == before, name)
            new = update(name, data)
            require(digest(new) == after, name + ' output')
            changes.append((path, new, stat.S_IMODE(path.stat().st_mode) if data else 0o644))
    # Preflight the entire pinned set first. Interrupted staging only accepts
    # those exact old/new files and must be rechecked before configuration.
    for path, data, mode in changes:
        publish(path, data, mode)
    for name, (_, after) in lock['files'].items():
        require(digest(regular(base / name)) == after, name)
    if phase in ('configured', 'built'):
        cfg = regular(base / '.config')
        selector = [row for row in cfg.splitlines() if row.startswith(
            (b'CONFIG_BUSYBOX_CUSTOM=', b'# CONFIG_BUSYBOX_CUSTOM '))]
        require(selector == [b'# CONFIG_BUSYBOX_CUSTOM is not set'], 'selector')
        options(cfg, 'BUSYBOX_DEFAULT_')
    if phase == 'built':
        def single(pattern):
            paths = list(base.glob('build_dir/target-*/' + pattern))
            require(len(paths) == 1 and paths[0].resolve() == paths[0], pattern)
            return regular(paths[0])
        options(single('busybox-default/busybox-1.38.0/.config'), '')
        require(digest(single('bash-5.3/variables.c')) == lock['prepared']['variables.c'][1],
                'prepared Bash')
        require(digest(single('root-qualcommax/etc/profile.d/busybox-history-file.sh')) ==
                lock['files'][PROFILE][1], 'installed profile')


if __name__ == '__main__':
    require(len(sys.argv) == 3, 'phase and build tree required')
    verify(sys.argv[2], sys.argv[1])
    print('AX6_SHELL_PRIVACY_OK', sys.argv[1])
