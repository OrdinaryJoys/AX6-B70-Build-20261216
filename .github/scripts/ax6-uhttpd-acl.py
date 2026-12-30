#!/usr/bin/env python3
"""Backport only openwrt/luci d38658bedbdd811b798da16b49301478c6cf21af.
Reject all other feed contents, including duplicate or widened grants.
"""
import argparse
import hashlib
import os
from pathlib import Path
import tempfile

BEFORE = 'e0e0e7deceabbb1218b5eefd7ae5a16b84956af275e583a520596c572f0b415c'
AFTER = '3b3c29a66e38cb5d185f33d85af69d832f5cf5e4b7b24c041ef09ecc99676c22'
REMOVED = b'\t\t\t\t"/*": ["read"],\n'


def apply(path, modify):
    if path.is_symlink() or not path.is_file():
        raise ValueError('missing or non-regular ACL')
    original = path.read_bytes()
    digest = hashlib.sha256(original).hexdigest()
    if digest == AFTER:
        return
    if not modify or digest != BEFORE or original.count(REMOVED) != 1:
        raise ValueError('unrecognized or uncorrected ACL ' + digest)
    updated = original.replace(REMOVED, b'')
    if hashlib.sha256(updated).hexdigest() != AFTER:
        raise ValueError('backport differs from upstream')
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
        try:
            stream.write(updated)
            stream.close()
            tmp.chmod(path.stat().st_mode & 0o777)
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)
    apply(path, False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('apply', 'check'))
    parser.add_argument('path', type=Path)
    args = parser.parse_args()
    try:
        apply(args.path, args.action == 'apply')
    except (ValueError, OSError) as err:
        parser.exit(1, f'luci-app-uhttpd ACL: {err}\n')
    print('luci-app-uhttpd ACL verified', AFTER)
