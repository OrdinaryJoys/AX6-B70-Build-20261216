"""Verify stock pins, staged content, and offline material without shell expansion."""
import hashlib
import re
import sys
from pathlib import Path


def require(test, name):
    if not test:
        raise ValueError(name)


def read(p):
    require(p.resolve(strict=True) == p.absolute() and p.is_file(), 'unsafe path')
    return p.read_bytes()


def sha(p):
    return hashlib.sha256(read(p)).hexdigest()


def variables(p):
    result = {}
    for line in read(p).decode().splitlines():
        if not line or line.startswith('#'):
            continue
        m = re.fullmatch(r'([A-Z][A-Z0-9_]*)=([A-Za-z0-9_:/.@+~-]+)', line)
        require(m and m[1] not in result, 'invalid or duplicate assignment')
        result[m[1]] = m[2]
    return result


def verify(root, mode, tree):
    d = variables(root / '.github/ax6-nss-lock.env')
    for f, name in [
        ('AX6-IPQ/.config-stock', 'STOCK_CONFIG_SHA256'),
        ('AX6-IPQ/nss-extra.config', 'STOCK_EXTRA_SHA256'),
        ('.github/ax6-source-patchset.sha256', 'SOURCE_PATCHSET_MANIFEST_SHA256'),
        ('.github/ax6-source-patchset.absent', 'SOURCE_PATCHSET_ABSENT_SHA256'),
        ('.github/ax6-r13-post.sha256', 'SOURCE_POST_DIY_SHA256'),
        ('.github/ax6-r13-archives.sha256', 'OFFLINE_ARCHIVES_SHA256'),
    ]:
        require(sha(root / f) == d[name], name)
    for name in ('OPENCLASH_REF','OPENCLASH_CORE_COMMIT_PIN','METACUBEXD_COMMIT_PIN','SOURCE_COMMIT'):
        require(re.fullmatch('[a-f0-9]{40}', d[name]), name)
    require(d['SOURCE_QCA_NSS_ECM_PKG_RELEASE'] == '22', 'ECM release')
    require(d['AX6_SOURCE_DATE_EPOCH'] == '1798185258', 'epoch')
    if mode == 'inputs':
        return
    f = 'post' if mode == 'stage' else 'archives'
    seen = set()
    for line in read(root / ('.github/ax6-r13-' + f + '.sha256')).decode().splitlines():
        h, n = line.split('  ')
        p = Path(n)
        require(n not in seen and n == str(p) and not p.is_absolute()
                and '..' not in p.parts and '.git' not in p.parts, 'unsafe or duplicate path')
        require(sha(tree / n) == h, n)
        seen.add(n)
    if mode == 'stage':
        require(len(seen) == 897, 'post count')
        require(read(tree/'version.date') == (d['AX6_SOURCE_DATE_EPOCH']+'\n').encode(), 'wrong epoch')
        meta = variables(tree/'.openclash-build.env')
        for k in ['OPENCLASH_ACTUAL_COMMIT','OPENCLASH_RESOLVED_COMMIT','OPENCLASH_CORE_COMMIT',
                  'METACUBEXD_COMMIT','METACUBEXD_ARCHIVE_SHA256','OPENCLASH_CORE_SHA256']:
            pin = 'OPENCLASH_REF' if k in ('OPENCLASH_ACTUAL_COMMIT','OPENCLASH_RESOLVED_COMMIT') else k+'_PIN'
            require(meta[k] == d[pin], k)
        require(sha(tree/'files/etc/openclash/core/clash_meta') == d['OPENCLASH_CORE_SHA256_PIN'], 'core')


if __name__ == '__main__':
    mode = sys.argv[1]
    require((mode == 'inputs' and len(sys.argv) == 2)
            or (mode in ('archives','stage') and len(sys.argv) == 3), 'invalid arguments')
    verify(Path(__file__).resolve().parents[2], mode, Path(sys.argv[-1]).absolute())
    print('R13 verified', mode)
