#!/usr/bin/env python3
"""R13 source/prepare admission and host models. No firmware or device approval."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
# Resolve the frozen harnesses next to this file even in isolated Python mode.
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import candidate as r5
import check as host
from candidate import checked, direct, identity, inventory, require

SOURCE = '918bb0dfc0ff5050a7abeed68552ffb0c8188490'
LOCK = 'c37b46cbde0bd481b619dcca8a5fb406752705e14b81761d0244b5a4e42989c9'
MANIFEST = 'bdf3cd057fde1841e8d45c644a424d88b83c6ee6afc659f2865fbed2565e88f4'
ECM = 'qca-nss-ecm'
PATCH = '032-ecm-ax6-guard-boot-fence-and-observed-retire.patch'
ECM_TREE = '6c995e915c29974e60af3e8c4573e960596fe297a909455a4f6a3a90a2e066cc'
# Full Git content + executable bit for all five package trees (172 files).
SOURCES = {
    'qca-nss-clients': '34753dea245c6fe05220d0caf85e68ae77d9a66052fd37eb291f2a784deed153',
    'qca-nss-dp': '696da0f8c32d87dcc0736aded9811ac0968bce44ed8bf7add0d4ce184358650f',
    'qca-nss-drv': '418f823b4de923e7238869a3dc92efe4529ae2ba063edc95760678b48f1935ca',
    ECM: 'c1b0a76b343b2d121b0116199ab671c1ad9707764d6fe1c2bac255904e12e3fd',
    'qca-ssdk': '2af7683c53bea31aca8d1432943bea264a00f21609300381792f0b6651f7fed3',
}


def policy():
    checked(HERE / 'candidate.py', '5fa0e07253ebd98496c2e85b3288fbb7edfc61af50a707d9dd82b698040d7bda')
    c = json.loads(checked(HERE / 'candidate-r5.json', r5.PIN))
    require(c['schema'] == 'rev02-r5-candidate-v1' and c['release_approved'] is False, 'R5 scope')
    authority = dict(c['authority'])
    authority['.github/ax6-nss-lock.env'] = LOCK
    authority['.github/ax6-source-patchset.sha256'] = MANIFEST
    for name, expected in authority.items():
        checked(direct(ROOT, name), expected)
    frozen = host.load(HERE / 'contract.json')
    require(c['base'] == frozen['locks']['SOURCE_COMMIT'] and c['base'] != SOURCE, 'parent lock')
    data = json.loads(checked(HERE / 'clients-r5.json', c['clients_manifest']))
    return c, frozen, r5.client_codes(c, data)


def package_digest(rows):
    normalized = {}
    for key, (mode, value) in rows.items():
        # Checkout and git archive differ by group-write, never executable bits.
        require(mode in (0o644, 0o664, 0o755, 0o775), 'source mode ' + key)
        normalized[key] = [mode & ~0o020, value]
    return identity(normalized)


def contract(source, c, frozen):
    locks = dict(frozen['locks'], SOURCE_COMMIT=SOURCE, SOURCE_PATCHSET_MANIFEST_SHA256=MANIFEST,
                 SOURCE_QCA_NSS_ECM_PKG_RELEASE='22')
    packages = {**frozen['packages'], ECM: '22'}
    require(set(packages) == set(SOURCES), 'package coverage')
    pins = {**frozen['source'], **c['additional_rules']}
    for name in set(c['changed']) & set(pins):
        pair = c['changed'][name]
        require(pins[name] == pair['before'], 'parent source ' + name)
        pins[name] = pair['after']
    patches = dict(frozen['patches'])
    for name in packages:
        rows = inventory(direct(source, c['packages'][name]['source_dir']))
        require(package_digest(rows) == SOURCES[name], 'package inputs ' + name)
        actual = sorted(key[8:] for key in rows if key.startswith('patches/'))
        if name == ECM:
            require(len(actual) == 21 and actual[-1] == PATCH, 'ECM21 patches')
            patches[name] = actual
        else:
            require(actual == patches[name], 'parent patch list ' + name)
    for name, expected in pins.items():
        checked(direct(source, name), expected)
    return dict(locks=locks, packages=packages, source=pins, patches=patches, prepared=frozen['prepared'])


def ecm_evidence(path, output):
    """Retain per-file evidence even if the immutable admission check rejects."""
    expected = json.loads(checked(HERE / 'ecm-r13-files.json'))
    require(len(expected) == 177 and identity(expected) == ECM_TREE, 'ECM file manifest')
    raw = inventory(path)
    # Retain all metadata in the report. r5.prepared still checks both stamps,
    # the date, sidecars, body count and the exact modes and file bytes.
    meta = {k: v for k, v in raw.items() if k == 'version.date' or k.startswith('.prepared_')}
    actual = {k: v for k, v in raw.items() if k not in meta}
    changed = {k: dict(expected=expected.get(k), actual=actual.get(k))
               for k in sorted(expected.keys() | actual.keys()) if expected.get(k) != actual.get(k)}
    result = dict(files=len(actual), expected=ECM_TREE, actual=identity(actual),
                  metadata=meta, differences=changed)
    host.save(output, result)
    print('ECM prepare', json.dumps(dict(files=len(actual), tree=result['actual'],
                                        count=len(changed), first=list(changed.items())[:10]),
                                    sort_keys=True), flush=True)
    return result


def prepared(path, pkg, projected):
    if not projected:
        return r5.prepared(path, pkg)
    # A post-build projection has no timestamps/stamps. Require exactly the
    # complete pre-pinned body including modes, never silently omit extra files.
    rows = inventory(path)
    require(len(rows) == pkg['files'] and identity(rows) == pkg['tree'], 'projection ' + pkg['dir'])
    return {name: h for name, (_, h) in rows.items()}, []


def admit(args, c, frozen, clients):
    spec = contract(args.source_root, c, frozen)
    trees = host.inputs(args, spec)
    receipts = {}
    for name in trees:
        pkg = c['packages'][name]
        if name == ECM:
            pkg = dict(pkg, files=177, tree=ECM_TREE)
        selected = [p.name for p in args.prepared.iterdir() if p.name == name or p.name.startswith(name + '-')]
        require(selected == [pkg['dir']] and direct(args.prepared, pkg['dir']) == trees[name],
                'prepared identity ' + name)
        if name == ECM and not args.compiled_snapshot:
            ecm_evidence(trees[name], args.output / 'ecm-prepare.json')
        rows, stamps = prepared(trees[name], pkg, args.compiled_snapshot)
        if name == r5.CLIENTS:
            require(rows == clients[1], 'clients27')
        receipts[name] = dict(tree=pkg['tree'], files=len(rows), stamps=stamps,
                              patches=len(spec['patches'][name]), inputs=SOURCES[name])
    return trees, dict(locks=spec['locks'], packages=receipts)


def run(args):
    require(args.sanitize, 'ASan+UBSan required')
    state = policy()
    c, frozen, clients = state
    trees, prior = admit(args, *state)
    fixture = args.output / 'fixture'
    before = r5.fixture(args.source_root, fixture, c, frozen)
    isolated = argparse.Namespace(output=args.output, source_root=fixture, cc=args.cc, sanitize=True)
    mdio = host.mdio(isolated, trees)
    commands = host.commands(isolated, trees)
    for name, expected in zip(('baseline26', 'roundtrip'), clients):
        rows = inventory(args.output / 'tunip-command-transaction' / name)
        require({k: h for k, (_, h) in rows.items()} == expected, 'clients ' + name)
    require(identity(inventory(fixture)) == before, 'fixture drift')
    require(policy() == state and admit(args, *state) == (trees, prior), 'admission drift')
    return dict(mdio=mdio, commands=commands, source=prior['locks'], admission=prior,
                fixture=before, clients=[295, 295], instrumentation='ASan+UBSan')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for key in ('source-root', 'prepared', 'output'):
        ap.add_argument('--' + key, type=Path, required=True)
    ap.add_argument('--cc', default='clang')
    ap.add_argument('--sanitize', action='store_true', required=True)
    ap.add_argument('--compiled-snapshot', action='store_true',
                    help='host-only check of a complete post-build projection, NOT a prepare check')
    args = ap.parse_args()
    for name in ('source_root', 'prepared', 'output'):
        path = getattr(args, name)
        require(path.absolute() == path.resolve(), 'indirect path ' + name)
        setattr(args, name, path.resolve())
    for parent in (args.source_root, args.prepared, HERE, ROOT / '.github'):
        require(not args.output.is_relative_to(parent), 'overlapping output')
    args.output.mkdir(parents=True, exist_ok=False)
    result = dict(status='FAILED', contract=host.digest(HERE / 'contract.json'), manifest=MANIFEST,
                  release_approved=False, target_tested=False, projected=args.compiled_snapshot)
    try:
        result['compiler'] = subprocess.check_output([args.cc, '--version'], text=True).splitlines()[0]
        result.update(run(args))
        result['status'] = ('PASS_R13_COMPILED_PROJECTION_HOST_ONLY' if args.compiled_snapshot
                            else 'PASS_R13_PREPARE_HOST_ONLY')
    except Exception as exc:
        result['error'] = str(exc)
        raise
    finally:
        host.save(args.output / 'REV02.json', result)
        print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
