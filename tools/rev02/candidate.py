#!/usr/bin/env python3
"""Isolated R5 host models for the reviewed 62-patch overlay. No release authority."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PIN = '1fdc3049ebede0b8a5b1942b003620fff126c4734707831b379e66a36b32a8cc'
CLIENTS = 'qca-nss-clients'
PATCH23 = '023-igs-ifb-find-reference.patch'
PATH23 = 'package/qca-nss/qca-nss-clients/patches/' + PATCH23
STAMP = re.compile(r'\.prepared_[0-9a-f]{32}_[0-9a-f]{32}')
sys.dont_write_bytecode = True


def require(ok, label):
    if not ok:
        raise ValueError(label)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(rows):
    return digest(json.dumps(rows, sort_keys=True, separators=(',', ':')).encode())


def checked(path, expected=None):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, 'nonregular or linked file ' + str(path))
    raw = path.read_bytes()
    require(expected is None or digest(raw) == expected, 'content drift ' + str(path))
    return raw


def direct(root, name):
    require(not Path(name).is_absolute() and '..' not in Path(name).parts, 'path escape')
    path = root / name
    require(path.resolve() == path.absolute(), 'indirect path ' + name)
    return path


def inventory(root):
    require(root.is_dir() and not root.is_symlink(), 'missing directory ' + str(root))
    rows = {}
    # os.walk can silently skip unreadable directories. Explicit iteration must succeed.
    dirs = [root]
    while dirs:
        for path in dirs.pop().iterdir():
            info = path.lstat()
            if stat.S_ISDIR(info.st_mode):
                dirs.append(path)
            else:
                rows[path.relative_to(root).as_posix()] = [stat.S_IMODE(info.st_mode), digest(checked(path))]
    return rows


def client_codes(c, data):
    original, diff = data['baseline26'], data['changes27']
    require(len(original) == 295 and list(diff) == ['tunipip6/nss_connmgr_tunipip6_sysctl.c'],
            'clients file counts')
    current = {**original, **diff}
    for stage, rows in [('baseline', original), ('candidate', current)]:
        proof = c['clients'][stage]
        require(len(rows) == 295 and identity(rows) == proof['strict'], stage + ' formal client rows')
        removed = proof['removed']
        require(set(removed) == {'nss_qdisc/igs/nss_ifb.c.orig', 'nss_qdisc/igs/nss_ifb.h.orig',
                                 'nss_qdisc/igs/nss_mirred.c.orig'}, 'unexpected legacy sidecars')
        # This is a set comparison over historical digests only. No .orig file
        # is created, copied, admitted, or passed to the fixture.
        historical = {**rows, **removed}
        require(len(historical) == 298 and identity(historical) == proof['legacy'], stage + ' lineage')
    return original, current


def policy():
    c = json.loads(checked(HERE / 'candidate-r5.json', PIN))
    require(c['schema'] == 'rev02-r5-candidate-v1' and c['release_approved'] is False, 'scope')
    for name, expected in c['authority'].items():
        checked(direct(ROOT, name), expected)
    frozen = json.loads((HERE / 'contract.json').read_bytes())
    require(frozen['locks']['SOURCE_COMMIT'] == c['base'], 'wrong parent')
    data = json.loads(checked(HERE / 'clients-r5.json', c['clients_manifest']))
    return c, frozen, client_codes(c, data)


def source_files(source, c, frozen):
    old = (ROOT / '.github/ax6-source-patchset.sha256').read_text().splitlines()
    rows = {k: v for v, k in (line.split('  ', 1) for line in old)}
    absent = (ROOT / '.github/ax6-source-patchset.absent').read_text().splitlines()
    require(len(rows) == len(old) == 851 and len(set(absent)) == 25, 'base inventory')
    for name in absent:
        require(not os.path.lexists(direct(source, name)), 'unexpected absent entry ' + name)
    for name, pair in c['changed'].items():
        if name in rows:
            require(rows[name] == pair['before'], 'base hash mismatch ' + name)
            rows[name] = pair['after']
    for name, h in rows.items():
        checked(direct(source, name), h)
    for name, h in {**frozen['source'], **c['additional_rules']}.items():
        if name in c['changed']:
            pair = c['changed'][name]
            require(h == pair['before'], 'frozen input mismatch')
            h = pair['after']
        checked(direct(source, name), h)
    for name, pkg in c['packages'].items():
        location = pkg['source_dir']
        table = inventory(direct(source, location))
        require(len(table) == pkg['source_files'] and identity(table) == pkg['source_tree'],
                'package input identity ' + name)
        patches = {location + '/' + path: h for path, (_, h) in table.items() if path.endswith('.patch')}
        require(len(patches) == pkg['patches'], 'patch count ' + name)
        rows.update(patches)
    require(len(rows) == c['extended']['entries'] and identity(rows) == c['extended']['digest'],
            'extended inventory drift')
    for name, pair in c['changed'].items():
        require(rows[name] == pair['after'], 'candidate overlay ' + name)
    return identity(rows)


def prepared(path, pkg):
    rows = inventory(path)
    stamps = sorted(k for k in rows if k.startswith('.prepared_'))
    require(len(stamps) == pkg['stamp_count'] and STAMP.fullmatch(stamps[0]), 'prepare stamp set')
    if len(stamps) == 2:
        require(stamps[1] == stamps[0] + '_check', 'prepare stamp pairing')
    for k in stamps:
        require(rows.pop(k)[1] == digest(b''), 'nonempty prepare stamp')
    if 'timestamp' in pkg:
        require(rows.pop('version.date')[1] == digest((str(pkg['timestamp']) + '\n').encode()), 'version.date')
    require(not any(k.endswith(('.orig', '.rej')) for k in rows), 'unexpected sidecar')
    require(len(rows) == pkg['files'] and identity(rows) == pkg['tree'], 'formal tree ' + pkg['dir'])
    return {name: h for name, (_, h) in rows.items()}, stamps


def admit(args, c, frozen, client_maps):
    checked(direct(args.source_root, '.config'), c['config'])
    root_id = source_files(args.source_root, c, frozen)
    trees, stamps = {}, {}
    for name, pkg in c['packages'].items():
        prefix = name + '-'
        selected = sorted(p.name for p in args.prepared.iterdir() if p.name == name or p.name.startswith(prefix))
        require(selected == [pkg['dir'].split('/')[0]], 'ambiguous prepared root ' + name)
        trees[name] = direct(args.prepared, pkg['dir'])
        rows, stamps[name] = prepared(trees[name], pkg)
        if name == CLIENTS:
            require(rows == client_maps[1], 'clients27 rows')
        for path, expected in frozen['prepared'].get(name, {}).items():
            require(rows.get(path) == expected, 'frozen witness ' + path)
    return trees, dict(source=root_id, stamps=stamps)


def change(raw, old, new):
    require(raw.count(old.encode()) == 1, 'nonunique fixture anchor')
    return raw.replace(old.encode(), new.encode())


def fixture(source, workspace, c, frozen):
    # Never run an edited admission check in the source checkout. Project
    # only the pinned host inputs, then re-pin both modified helper files.
    workspace.mkdir()
    for name, expected in {**frozen['source'], **c['additional_rules']}.items():
        if name in c['changed']:
            expected = c['changed'][name]['after']
        path = workspace / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(checked(direct(source, name), expected))
    prefix = 'tests/tunip-command-transaction/'
    profile, code = workspace / prefix / 'profile.json', workspace / prefix / 'source.py'
    raw = profile.read_bytes()
    for pair in c['clients'].values():
        raw = change(raw, pair['legacy'], pair['strict'])
    profile.write_bytes(raw)
    m = c['clients']['baseline']
    raw = change(code.read_bytes(), m['legacy'], m['strict'])
    raw = change(raw, 'len(code) == 298', 'len(code) == 295')
    anchor = "    actual = {f.name: sha(f.read_bytes()) for f in sorted((PACKAGE/'patches').glob('*.patch'))}"
    raw = change(raw, anchor, "    expected['" + PATCH23 + "'] = '" + c['changed'][PATH23]['after'] + "'\n" + anchor)
    code.write_bytes(raw)
    for name, h in c['test_projection'].items():
        checked(workspace / name, h)
    return identity(inventory(workspace))


def run(args):
    c, frozen, client_maps = policy()
    trees, prior = admit(args, c, frozen, client_maps)
    spec = importlib.util.spec_from_file_location('rev02_frozen', HERE / 'check.py')
    host = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(host)
    isolated = argparse.Namespace(output=args.output, source_root=args.output / 'fixture',
                                  cc=args.cc, sanitize=True)
    before = fixture(args.source_root, isolated.source_root, c, frozen)
    mdio = host.mdio(isolated, trees)
    commands = host.commands(isolated, trees)
    for name, reference in zip(('baseline26', 'roundtrip'), client_maps):
        path = args.output / 'tunip-command-transaction' / name
        actual = {k: h for k, (_, h) in inventory(path).items()}
        require(actual == reference, 'clients ' + name + ' drift')
    require(identity(inventory(isolated.source_root)) == before, 'fixture changed')
    require(policy() == (c, frozen, client_maps), 'policy changed')
    require(admit(args, c, frozen, client_maps) == (trees, prior), 'inputs changed')
    return dict(scope='R5_ISOLATED_HOST_ONLY', base=c['base'], overlays=c['overlays'],
                compiler=subprocess.check_output([args.cc, '--version'], text=True).splitlines()[0],
                instrumentation='ASan+UBSan', mdio=mdio, commands=commands, admission=prior,
                fixture=before, clients=[295, 295], packages={k: v['tree'] for k, v in c['packages'].items()})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('source-root', 'prepared', 'output'):
        parser.add_argument('--' + key, type=Path, required=True)
    parser.add_argument('--cc', default='clang')
    args = parser.parse_args()
    for root in (args.source_root, args.prepared, args.output):
        require(root.absolute() == root.resolve(), 'indirect top-level path')
    args.output = args.output.resolve()
    for path in (args.source_root, args.prepared, ROOT):
        require(not args.output.is_relative_to(path.resolve()), 'output overlaps inputs')
    args.output.mkdir(parents=True, exist_ok=False)
    result = dict(status='FAILED', contract=PIN, release_approved=False, target_tested=False)
    try:
        result.update(run(args))
        result['status'] = 'PASS_R5_HOST_ONLY'
    except Exception as exc:
        result['error'] = str(exc)
        raise
    finally:
        (args.output / 'REV02-R5.json').write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
        print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
