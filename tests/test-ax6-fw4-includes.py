#!/usr/bin/env python3
"""Exercise the actual AX6 template with inert fw4 state and no nft or ubus."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / 'AX6-IPQ/files/usr/share/firewall4/main.uc'
PROVIDER = '''let fw4 = {
    state: json(getenv("STATE")),
    load: function(use_statefile) {},
    read_state: function() { return json(getenv("STAGED")); }
};'''
parser = argparse.ArgumentParser()
parser.add_argument('--full', action='store_true', help='also exercise unchanged 90s timeout')
parser.add_argument('--template', type=Path, default=TEMPLATE)
parser.add_argument('--baseline', action='store_true', help='record old behavior, not a passing gate')
args = parser.parse_args()
source = args.template.read_text()
ucode = shlex.split(os.environ.get('AX6_TEST_UCODE', 'ucode'))
shell = shlex.split(os.environ.get('AX6_TEST_SHELL', '/bin/bash'))
for anchor in ['let fw4 = require("fw4");', 'include("templates/ruleset.uc", { fw4, type, exists, length, include });', '], 90000);']:
    if source.count(anchor) != 1:
        raise SystemExit('template anchor changed: ' + anchor)

# name, managed/optional/nft order, script, expected rc, expected calls, action,
# pidof status, effective fallback, overwrite, staged state
cases = [
    ('success', 'M', 'exit 0', 0, 'M'),
    ('child-37', 'M', 'exit 37', 37, 'M'),
    ('signal', 'M', 'kill -TERM $$', 1, 'M'),
    ('timeout', 'M', 'exec sleep 3', 1, 'M'),
    ('missing-after-render', 'M', None, 1, ''),
    ('empty-managed', 'M', '', 1, ''),
    ('empty-before-start', 'M', '', 1, '', 'start'),
    ('empty-before-print', 'M', '', 1, '', 'print'),
    ('missing-before-start', 'M', None, 1, '', 'start'),
    ('optional-37', 'O', '', 0, 'O', 'includes', 1),
    ('optional-then-failure', 'OM', 'exit 37', 37, 'OM'),
    ('failure-before-optional', 'MO', 'exit 37', 37, 'MO'),
    ('duplicate', 'MM', 'exit 0', 1, ''),
    ('inactive', '', '', 0, '', 'includes', 1),
    ('ignored-before-render', 'N', '', 1, '', 'start'),
    ('stopped-at-boot', '', '', 0, '', 'start', 1),
    ('explicit-off', '', '', 0, '', 'start', 0, '0'),
    ('overwrite-off', '', '', 0, '', 'start', 0, '1', '0'),
    ('overwrite-on', '', '', 1, '', 'start', 0, '0', '1'),
    ('unknown-enabled', '', '', 1, '', 'start', 0, '-'),
    ('unknown-process', '', '', 1, '', 'start', 127),
    ('active-no-include', '', '', 1, ''),
    ('no-includes-property', '', '', 0, '', 'start', 1),
    ('staged-empty', 'M', '', 1, '', 'start', 0, '1', '-', 'null'),
    ('staged-mismatch', 'M', '', 1, '', 'start', 0, '1', '-', '{}'),
    ('print-current', 'M', '', 0, '', 'print', 0, '1', '-', 'null'),
    ('render-only', 'M', '', 0, '', 'start'),
    ('duplicate-render', 'MM', '', 1, '', 'start'),
]
if args.full:
    cases += [('full-90s', 'M', 'exec sleep 95', 1, 'M'),
              ('full-37', 'M', 'exit 37', 37, 'M'),
              ('full-ok', 'M', 'exit 0', 0, 'M')]


def execute(case):
    def trial(name, order, script, expected, trace, action='includes',
              pid=0, enabled='1', overwrite='-', staged=None):
        with tempfile.TemporaryDirectory(prefix='fw4-test-') as tmp:
            d = Path(tmp)
            managed = d / 'openclash.include'
            other = d / 'optional.include'
            if script is not None:
                managed.write_text('printf M >> "$TRACE"\n' + script + '\n')
            if name.startswith('empty-'):
                managed.write_bytes(b'')
            other.write_text('printf O >> "$TRACE"\nexit 37\n')
            for key, body in {
                'sh': 'exec ' + shlex.join(shell) + ' "$@"',
                'pidof': 'exit "$PIDOF"',
                'uci': '''case "$3" in
                'openclash.@overwrite[0].enable') v=$OVERWRITE ;;
                openclash.config.enable) v=$ENABLED ;;
                *) exit 2 ;;
                esac
                [ "$v" != - ] || exit 1
                echo "$v"''',
            }.items():
                (d/key).write_text('#!/bin/sh\n' + body + '\n')
                (d/key).chmod(0o700)
            state = json.dumps({'includes': [
                {'type':'nftables' if k=='N' else 'script',
                 'path':str(other if k=='O' else managed)} for k in order]})
            if name == 'no-includes-property':
                state = '{}'
            env = dict(os.environ, PATH=tmp + os.pathsep + os.environ['PATH'],
                       STATE=state, STAGED=staged or state, ACTION=action,
                       FW4_STATEFILE=str(d/'stage'), PIDOF=str(pid), ENABLED=enabled,
                       OVERWRITE=overwrite, TRACE=str(d/'trace'))
            text = source.replace('let fw4 = require("fw4");', PROVIDER)
            text = text.replace('include("templates/ruleset.uc", { fw4, type, exists, length, include });',
                                'print("rendered");')
            text = text.replace("'/var/etc/openclash.include'", json.dumps(str(managed)))
            if not name.startswith('full-'):
                text = text.replace('], 90000);', '], 1800);')
            (d/'main.uc').write_text(text)
            p = subprocess.run(ucode + ['-T','-S', str(d/'main.uc')], cwd=d, env=env,
                               text=True, capture_output=True, timeout=108)
            calls = (d/'trace').read_text() if (d/'trace').exists() else ''
            status_ok = (p.returncode > 0 if script is None else p.returncode == expected)
            ok = status_ok and calls == trace
            if action != 'includes':
                ok = ok and (p.stdout.strip() == ('rendered' if expected == 0 else ''))
            if name == 'signal':
                ok = ok and 'exit code -15' in p.stderr
            if name in ('timeout','full-90s'):
                ok = ok and 'exit code -9' in p.stderr
            if name in ('child-37','full-37','optional-37'):
                ok = ok and 'exit code 37' in p.stderr
            return dict(name=name, rc=p.returncode, expected=expected, calls=calls,
                        expected_calls=trace, ok=ok, error=p.stderr.strip().replace(tmp,'$TMP'))
    return trial(*case)


if not shutil.which(shell[0]):
    raise SystemExit('missing test shell')
shell[0] = shutil.which(shell[0])
with ThreadPoolExecutor(max_workers=4) as pool:
    results = list(pool.map(execute, cases))
for result in results:
    print(json.dumps(result, sort_keys=True))
if not args.baseline and not all(row['ok'] for row in results):
    raise SystemExit(1)
