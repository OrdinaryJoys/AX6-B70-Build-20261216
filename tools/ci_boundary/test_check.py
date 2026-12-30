#!/usr/bin/env python3
"""Policy regression tests with in-memory inputs and disposable metadata copies only."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check as gate


NSS = 'build-AX6-NSS.yml'
LINT = 'lint.yml'
IPQ = 'build-AX6-IPQ.yml'


class TestBoundary(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = gate.files(gate.ROOT)
        cls.docs = {k: gate.parse(v) for k, v in cls.raw.items()}
        cls.policy = json.loads(gate.regular(gate.HERE / 'policy.json'))
        cls.frozen = {k: hashlib.sha256(v).hexdigest() for k, v in cls.raw.items()}

    def test_current(self):
        result = gate.validate(self.raw, self.policy, self.frozen)
        self.assertEqual((result['workflows'], result['jobs']), (7, 9))
        self.assertEqual((result['actions'], result['checkouts'], result['uploads']), (43, 15, 24))

    def test_yaml(self):
        for label, bad in {
            'duplicate': b'permissions: {}\npermissions: {}\n',
            'case': b'permissions: {}\nPermissions: {}\n',
            'nested': b'on: {a: yes, a: no}\n',
            'anchor': b'on: &alias {}\n',
            'merge': b'on: {<<: {}}\n',
            'tag': b'on: !!str foo\n',
            'collection-key': b'? [one, two]\n: test\n',
            'documents': b'---\non: {}\n---\non: {}\n',
            'syntax': b'on: [\n',
            'depth': b'on: '+b'['*40+b']'*40,
            'encoding': b'on: \xff\n',
        }.items():
            with self.subTest(label=label), self.assertRaises(gate.Deny):
                gate.parse(bad)
        print('YAML rejects 11')

    def test_metadata(self):
        def change(label, name, mutate):
            doc = copy.deepcopy(self.docs[name])
            mutate(doc)
            with self.subTest(label=label):
                try:
                    actual = gate.project(name, doc)
                except gate.Deny:
                    return
                self.assertNotEqual(actual, self.policy[name])

        def build(d):
            return d['jobs']['build']

        def action(d, prefix):
            return next(s for s in build(d)['steps'] if s.get('uses', '').startswith(prefix))

        def step(d, title):
            return next(s for s in build(d)['steps'] if s.get('name') == title)

        def lint_steps(d):
            return d['jobs']['lint']['steps']

        def lint_gate(d):
            return next(s for s in lint_steps(d) if s.get('name') == 'Verify offline CI boundary')

        def replace(d, action_name):
            action(d, 'actions/checkout')['uses'] = action_name

        rules = {
            'dispatch': lambda d: d['on'].update(issues={}),
            'ai-input': lambda d: d['on']['workflow_dispatch']['inputs'].update(text={'type':'string'}),
            'dispatch-type': lambda d: d['on']['workflow_dispatch']['inputs']['variant'].update(type='string'),
            'checkout-auth': lambda d: action(d, 'actions/checkout')['with'].update(token='unused'),
            'checkout-key': lambda d: action(d, 'actions/checkout')['with'].update({'ssh-key':'unused'}),
            'checkout-default': lambda d: action(d, 'actions/checkout').pop('with'),
            'checkout-state': lambda d: action(d, 'actions/checkout')['with'].update({'persist-credentials':'true'}),
            'foreign-ref': lambda d: action(d, 'actions/checkout')['with'].update(ref='moving-branch'),
            'changed-pin': lambda d: replace(d, 'actions/checkout@'+'0'*40),
            'floating': lambda d: replace(d, 'actions/checkout@v4'),
            'cache': lambda d: replace(d, 'actions/cache@'+'0'*40),
            'new-agent': lambda d: replace(d, 'example/offline-agent@'+'0'*40),
            'upload-hidden': lambda d: action(d,'actions/upload-artifact')['with'].update({'include-hidden-files':'true'}),
            'upload-path': lambda d: action(d,'actions/upload-artifact')['with'].update(path='other/'),
            'read-only': lambda d: d['permissions'].update(contents='write'),
            'oidc': lambda d: d['permissions'].update({'id-token':'write'}),
            'env-key': lambda d: d['env'].update(TEST='${{ secrets.TEST_MARKER }}'),
            'workflow-default': lambda d: d.update(defaults={}),
            'job-permission': lambda d: build(d).update(permissions={'contents':'write'}),
            'job-runner': lambda d: build(d).update({'runs-on':'self-hosted'}),
            'job-environment': lambda d: build(d).update(environment='test'),
            'job-if': lambda d: build(d).update({'if': 'always()'}),
            'reusable': lambda d: build(d).update(uses='other.yml'),
            'ssh-check': lambda d: build(d)['steps'][0].update(run='true'),
            'release-check': lambda d: step(d, 'Enforce release-gate policy (no silently disabled check)').update(run='true'),
            'removed': lambda d: build(d)['steps'].pop(0),
            'conditions': lambda d: build(d)['steps'][0].update({'continue-on-error':'true'}),
            'extra-command': lambda d: build(d)['steps'].append({'run':'true'}),
            'undocumented-ref': lambda d: next(s for s in build(d)['steps'] if s.get('id')=='prefix-contract').update(run='true'),
            'step-env': lambda d: build(d)['steps'][0]['env'].update(SSH_INPUT='false'),
        }
        for label, fn in rules.items():
            change(label, NSS, fn)
        lint_rules = {
            'pr-event': lambda d: d['on'].update(pull_request_target={}),
            'pr-ref': lambda d: d['on']['push']['branches'].append('*'),
            'lint-skip': lambda d: lint_gate(d).update({'if':'false'}),
            'lint-body': lambda d: lint_gate(d).update(run='true'),
            'lint-order': lambda d: lint_steps(d).reverse(),
        }
        for label, fn in lint_rules.items():
            change(label, LINT, fn)
        print('Metadata rejects', len(rules) + len(lint_rules))

    def test_tools_tarball(self):
        digest = 'd2f0ef872f39e2fe4b1b01feb62b0001383207239b9f8041f98a95564161d053'
        line = "echo '"+digest+"  /tmp/kexec-tools.tar.xz' | sha256sum --check --strict -"
        for file, job in [(NSS, 'tools'), ('build-kexec-tools.yml', 'build')]:
            doc = copy.deepcopy(self.docs[file])
            step, = [s for s in doc['jobs'][job]['steps'] if s.get('name') == 'Build kexec-tools']
            script = step['run']
            self.assertEqual(script.count(line), 1)
            self.assertTrue(script.startswith('set -euo pipefail'))
            self.assertLess(script.index('kexec-tools-2.0.28.tar.xz'), script.index(line))
            self.assertLess(script.index(line), script.index('tar -xJf /tmp/kexec-tools.tar.xz'))
            for replacement in ('', line.replace(digest, '0'*64)):
                step['run'] = script.replace(line, replacement)
                self.assertNotEqual(gate.project(file, copy.deepcopy(doc)), self.policy[file])
        print('Kexec rejects 4')

    def test_no_inline_context(self):
        for text in ('${{ github.event.issue.body }}', '${{ secrets.TEST_MARKER }}', 'ACTIONS_CACHE_URL',
                     'GITHUB_EVENT_PATH', 'GITHUB_TOKEN', 'GH_TOKEN', 'ACTIONS_ID_TOKEN_REQUEST_TOKEN',
                     'ACTIONS_RUNTIME_TOKEN', 'gh release', 'gh cache'):
            d = copy.deepcopy(self.docs[IPQ])
            cmd = next(s for s in d['jobs']['build']['steps'] if 'run' in s)
            cmd['run'] += '\n# ' + text + '\n'
            with self.subTest(text=text), self.assertRaisesRegex(gate.Deny, 'inline-context'):
                gate.project(IPQ, d)
        print('Inline rejects 10')

    def test_external_freeze(self):
        differing = dict(self.raw)
        differing[IPQ] += b'\n# ordinary comment\n'
        gate.validate(differing, self.policy)
        with self.assertRaisesRegex(gate.Deny, 'revision-drift'):
            gate.validate(differing, self.policy, self.frozen)

    def test_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            w = root / '.github/workflows'
            w.mkdir(parents=True)
            for k, data in self.raw.items():
                (w / k).write_bytes(data)
            table = root / 'frozen'
            table.write_text(''.join(f'{v}  {k}\n' for k, v in self.frozen.items()))
            self.assertEqual(gate.freeze_table(table), self.frozen)
            self.assertEqual(gate.files(root), self.raw)
            table.write_text(table.read_text()*2)
            with self.assertRaises(gate.Deny):
                gate.freeze_table(table)
            (w/'unknown.yaml').write_text('name: test')
            with self.assertRaises(gate.Deny):
                gate.files(root)
            (w/'unknown.yaml').unlink()
            (w/NSS).unlink()
            with self.assertRaises(gate.Deny):
                gate.files(root)
            (w/NSS).symlink_to(w/IPQ)
            with self.assertRaises(gate.Deny):
                gate.files(root)
            (w/NSS).unlink()
            (w/NSS).write_bytes(b' '*(1+gate.MAX_BYTES))
            with self.assertRaises(gate.Deny):
                gate.files(root)
            marker = b'DO_NOT_ECHO_TEST_STRING'
            (w/NSS).write_bytes(b'bad: ['+marker)
            run = [sys.executable, '-IB' if sys.flags.isolated else '-B', str(gate.HERE/'check.py'), '--root', str(root)]
            out = subprocess.run(run, stderr=subprocess.STDOUT, stdout=subprocess.PIPE, check=False)
            self.assertNotEqual(out.returncode, 0)
            self.assertIn(b'DENY', out.stdout)
            self.assertNotIn(marker, out.stdout)
            print('Files and CLI rejects 6')


if __name__ == '__main__':
    unittest.main(verbosity=2)
