#!/usr/bin/env python3
"""Current AX6 host regressions. This subset never qualifies release or device operation."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
HERE = ROOT / 'tools/rev02'
sys.dont_write_bytecode = True
SUITES = (
    ('dp-bridge-owner', 10, 9), ('ssdk-i2c-node-owner', 10, 9),
    ('ssdk-mdio-node-leases', 16, 13), ('ssdk-phy-node-leases', 28, 20),
    ('ssdk-mdio-table-admission', 12, 11),
)


def need(ok, why):
    if not ok:
        raise ValueError(why)


def digest(p):
    need(p.is_file() and not p.is_symlink(), 'absent or indirect input ' + str(p))
    return hashlib.sha256(p.read_bytes()).hexdigest()


def load(path):
    return json.loads(path.read_text())


def save(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + '\n')


def inputs(args, contract):
    source = args.source_root
    lock = (ROOT / '.github/ax6-nss-lock.env').read_text()
    trees = {}
    for key, value in contract['locks'].items():
        need(re.findall('^' + key + '=(.*)$', lock, re.M) == [value], 'lock ' + key)
    for name, release in contract['packages'].items():
        package = source / 'package/qca-nss' / name
        need(re.findall(r'^PKG_RELEASE:=(.*)$', (package / 'Makefile').read_text(), re.M) == [release], name)
        files = sorted((package / 'patches').iterdir())
        need([p.name for p in files] == contract['patches'][name], 'patch inventory ' + name)
        choices = [p for p in args.prepared.iterdir() if p.is_dir() and not p.is_symlink()
                   and (p.name == name or p.name.startswith(name + '-'))]
        need(len(choices) == 1, 'expected one prepared tree ' + name)
        trees[name] = choices[0]
    for key, value in contract['source'].items():
        need(digest(source / key) == value, 'source drift ' + key)
    for name, files in contract['prepared'].items():
        for key, value in files.items():
            need(digest(trees[name] / key) == value, 'prepared drift ' + name + '/' + key)
    return trees


def run(args, name, tree, baseline=None):
    out = args.output / name
    command = [sys.executable, '-B', str(args.source_root / 'tests' / ('test-' + name + '.py'))]
    if name == 'tunip-command-transaction':
        command.append('--clients')
    command.extend([str(tree), '--cc', args.cc, '--output', str(out)])
    if baseline:
        command.extend(['--baseline', str(baseline)])
    if args.sanitize:
        command.append('--sanitize')
    proc = subprocess.run(command, capture_output=True, timeout=900)
    (args.output / (name + '.stdout')).write_bytes(proc.stdout)
    (args.output / (name + '.stderr')).write_bytes(proc.stderr)
    need(proc.returncode == 0 and not proc.stderr, 'runner failed ' + name)
    return load(out / 'RESULTS.json')


def mdio(args, trees):
    dp, ssdk = trees['qca-nss-dp'], trees['qca-ssdk']
    base = args.output / 'witness'
    base.mkdir()
    shutil.copyfile(dp / 'nss_dp_switchdev.c', base / 'nss_dp_switchdev.c')
    shutil.copytree(ssdk / 'include', base / 'include')
    (base / 'src/init').mkdir(parents=True)
    shutil.copyfile(ssdk / 'src/init/ssdk_dts.c', base / 'src/init/ssdk_dts.c')
    spec = importlib.util.spec_from_file_location('context', args.source_root / 'tests/edma_patch_context.py')
    context = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(context)
    # 048 adds two lines before the 046 hunk in the same compilation unit.
    # Undo that file's complete 048 diff first, never accept a shifted hunk.
    for number in ('019', '048', '046', '045', '044'):
        name = 'qca-nss-dp' if number == '019' else 'qca-ssdk'
        patch, = (args.source_root / 'package/qca-nss' / name / 'patches').glob(number + '-*.patch')
        raw = patch.read_bytes()
        if number == '048':
            boundary = b'--- a/src/init/ssdk_plat.c\n'
            need(raw.count(boundary) == 1, '048 file boundary')
            raw = raw.split(boundary)[0]
        target = 'nss_dp_switchdev.c' if number == '019' else 'src/init/ssdk_dts.c'
        before = (base / target).read_bytes()
        p = subprocess.run(['patch', '-R', '-f', '-p1', '-F0'], input=raw,
                           cwd=base, capture_output=True, timeout=20)
        (base / (number + '.log')).write_bytes(p.stdout + p.stderr)
        need(p.returncode == 0 and not re.search(rb'offset|fuzz|fail|reject', p.stdout + p.stderr, re.I), number)
        expected, record = context.inspect_patch(base, raw)
        need(expected == {target: before}, 'witness forward mismatch ' + number)
        save(base / (number + '.json'), record)
    results = {}
    for name, count, rejected in SUITES:
        result = run(args, name, dp if name.startswith('dp-') else ssdk,
                     None if name.endswith('table-admission') else base)
        rc = [r['returncode'] for r in result['records']]
        need(len(rc) == count and rc[0] == 0 and rc.count(86) == rejected and
             set(rc) == {0, 86}, 'incomplete host cases ' + name)
        results[name] = {'records': count, 'rejected': rejected}
    return results


def client_view(root, output):
    # include/package.mk emits an empty paired _check stamp. The upstream
    # tunip runner admits the base stamp only. Preserve every other byte.
    pairs = list(root.glob('.prepared_*_check'))
    if not pairs:
        return root
    need(len(pairs) == 1, 'duplicate prepare checks')
    extra, = pairs
    match = re.fullmatch(r'(\.prepared_[0-9a-f]{32}_[0-9a-f]{32})_check', extra.name)
    need(match is not None, 'invalid prepare check name')
    stamp = root / match[1]
    for marker in (stamp, extra):
        need(not marker.is_symlink() and marker.is_file() and marker.stat().st_size == 0,
             'unmatched or nonempty prepare check')
    view = output / 'clients-code'
    shutil.copytree(root, view, symlinks=True)
    (view / extra.name).unlink()
    save(output / 'clients-metadata.json', {p.name: digest(p) for p in (stamp, extra)})
    return view


def commands(args, trees):
    original = trees['qca-nss-clients']
    clients = client_view(original, args.output)
    report = run(args, 'tunip-command-transaction', clients)
    need((report['status'], report['positive_count'], report['source_negative_count']) ==
         ('PASS_HOST_TUNIP_COMMAND_CONTRACT_ONLY', 58, 22), 'tunip receipt')
    spec = importlib.util.spec_from_file_location('command_host', args.source_root / 'tests/test-nss-command-inputs.py')
    suite = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(suite)
    # Existing aggregate fixture needs the pre-027 tunip ABI for linking only.
    # Mirror must be byte-identical to the active clients tree. Current tunip
    # is exercised separately above, including its 22 native negative cases.
    baseline = args.output / 'tunip-command-transaction/baseline26'
    name = 'mirror/nss_mirror_ctl.c'
    need(digest(baseline / name) == digest(clients / name), 'mirror changed by tunip reversal')
    bodies, types, provenance = suite.source.render(trees['qca-nss-drv'], baseline)
    if clients != original:
        current = suite.source.inventory(original)
        projection = suite.source.inventory(clients)
        projection.update(load(args.output / 'clients-metadata.json'))
        need(current == projection, 'clients prepare projection drift')
    runner = suite.Run(argparse.Namespace(output=args.output / 'commands', cc=args.cc, sanitize=args.sanitize))
    cases = [c for c in suite.CASES if not c.startswith('tunip-')]
    negatives = [r for r in suite.NEGATIVES if not r[0].startswith('tunip-')]
    need(len(set(cases)) == 15 and len(set(negatives)) == 18, 'NSS obligations')
    binary = runner.compile('positive', bodies, types, provenance)
    for case in cases + ['kernel-numeric-model']:
        p = runner.invoke('positive/' + case, [str(binary), case])
        need(p.returncode == 0 and p.stdout == ('PASS ' + case + '\n').encode() and not p.stderr, case)
    for name, case, marker in negatives:
        stem = 'negative/' + name
        binary = runner.compile(stem, suite.mutations.changed(bodies, name), types, provenance)
        p = runner.invoke(stem + '/run', [str(binary), case])
        need(p.returncode == 86 and not p.stdout and p.stderr == ('NSS_INPUT:' + marker + '\n').encode(), name)
    save(args.output / 'commands/records.json', runner.commands)
    return {'scan_ppe_mirror': [15, 18], 'current_tunip': [58, 22], 'numeric_model': 1}


def main():
    ap = argparse.ArgumentParser()
    for key in ('source-root', 'prepared', 'output'):
        ap.add_argument('--' + key, type=Path, required=True)
    ap.add_argument('--cc', default='cc')
    ap.add_argument('--sanitize', action='store_true')
    args = ap.parse_args()
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=False)
    contract = load(HERE / 'contract.json')
    result = {'status': 'FAILED', 'contract': digest(HERE / 'contract.json'),
              'source': contract['locks'], 'release_approved': False,
              'instrumentation': 'ASan+UBSan' if args.sanitize else 'NOT COVERED',
              'compiler': subprocess.check_output([args.cc, '--version'], text=True).splitlines()[0]}
    try:
        trees = inputs(args, contract)
        result['mdio'] = mdio(args, trees)
        result['commands'] = commands(args, trees)
        inputs(args, contract)
        result['status'] = 'PASS_CURRENT_HOST_SUBSET'
    except Exception as exc:
        result['error'] = str(exc)
        raise
    finally:
        save(args.output / 'REV02.json', result)
        print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
