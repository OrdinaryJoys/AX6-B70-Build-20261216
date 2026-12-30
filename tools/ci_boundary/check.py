#!/usr/bin/env python3
"""Read a stationary checkout as data. Never execute its workflows or import its code."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import sys

try:
    import yaml
except ImportError:
    sys.exit("CI boundary: required PyYAML missing")

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
FILES = ("build-AX6-IPQ.yml", "build-AX6-NSS.yml", "build-IMM.yml", "build-LEDE.yml",
         "build-kexec-tools.yml", "lint.yml", "sync-check.yml")
CHECKOUT = "actions/checkout@9c091bb21b7c1c1d1991bb908d89e4e9dddfe3e0"
UPLOAD = "actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a"
ACTIONS = {
    CHECKOUT, UPLOAD,
    "jlumbroso/free-disk-space@54081f138730dfa15788a46383842cd2f914a1be",
    "easimon/maximize-build-space@fc881a613ad2a34aca9c9624518214ebc21dfc0c",
}
PINNED_STEPS = {
    "Verify AX6 Guard V2 packaging and both build gates",
    "Require isolated stock build without SSH",
    "Enforce release-gate policy (no silently disabled check)",
    "Verify offline CI boundary",
    "Release tag provenance check",
    "Build kexec-tools",
}
PINNED_PRODUCERS = {"prefix-contract", "phy-contract", "ssdk-sanitizer-contract"}
RUN_DENY = re.compile(
    r"\$\{\{|\b(?:GITHUB_(?:TOKEN|EVENT_PATH|HEAD_REF|CONTEXT|ACTOR)|GH_TOKEN|"
    r"ACTIONS_(?:RUNTIME|ID_TOKEN(?:_REQUEST)?|CACHE|RESULTS)_(?:URL|TOKEN))\b|"
    r"\bgh\s+(?:release|cache)\b|/actions/caches\b|/releases/assets\b", re.I)
MAX_BYTES = 1 << 20


class Deny(ValueError):
    """Reason is a constant, never text taken from the candidate."""


def require(value, code):
    if not value:
        raise Deny(code)


class Loader(yaml.BaseLoader):
    """Use string keys (including 'on'); refuse graph shortcuts and ambiguous mapping keys."""
    depth = 0

    def compose_node(self, parent, index):
        self.depth += 1
        event = self.peek_event()
        require(self.depth <= 32, 'depth')
        require(not self.check_event(yaml.events.AliasEvent)
                and event.anchor is None and event.tag is None, 'yaml-graph')
        node = super().compose_node(parent, index)
        self.depth -= 1
        return node

    def construct_mapping(self, node, deep=False):
        seen = set()
        for k, _ in node.value:
            require(isinstance(k, yaml.ScalarNode)
                    and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_-]*', k.value), 'yaml-key')
            require(k.value.casefold() not in seen, 'duplicate-key')
            seen.add(k.value.casefold())
        return super().construct_mapping(node, deep=deep)


def regular(p):
    info = p.lstat()
    require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= MAX_BYTES, 'file-type-or-size')
    data = p.read_bytes()
    require(len(data) == info.st_size, 'size-change')
    return data


def files(root):
    directory = root / '.github' / 'workflows'
    require(all(stat.S_ISDIR(p.lstat().st_mode) for p in (root, directory.parent, directory)),
            'workflow-directory')
    require({p.name for p in directory.iterdir()} == set(FILES), 'workflow-set')
    return {name: regular(directory / name) for name in FILES}


def parse(data):
    try:
        obj = yaml.load(data.decode('utf-8'), Loader=Loader)
    except (yaml.YAMLError, UnicodeError, RecursionError, OverflowError) as exc:
        raise Deny('yaml-invalid') from exc
    require(type(obj) is dict, 'document')
    return obj


def project(name, obj):
    """Keep the full declarative surface and ordered step list; pin admission and ref producers."""
    require(obj.get('permissions') == {'contents': 'read'}, 'read-only')
    require(type(obj.get('on')) is dict, 'event-map')
    events = {'workflow_dispatch'}
    if name == 'lint.yml':
        events.update({'push', 'pull_request'})
    if name == 'sync-check.yml':
        events.add('schedule')
    require(set(obj['on']) == events, 'events')
    require(type(obj.get('jobs')) is dict and obj['jobs'], 'jobs')
    for job in obj['jobs'].values():
        require(type(job) is dict and set(job) <= {
            'name', 'if', 'runs-on', 'steps', 'timeout-minutes'
        } and job.get('runs-on') == 'ubuntu-22.04', 'job-boundary')
        require(type(job.get('steps')) is list and job['steps'], 'steps')
        for step in job['steps']:
            require(type(step) is dict and set(step) <= {
                'name', 'if', 'id', 'timeout-minutes', 'working-directory',
                'uses', 'run', 'env', 'with'
            } and ('uses' in step) != ('run' in step), 'step-boundary')
            if 'uses' in step:
                action = step['uses']
                require(type(action) is str and action in ACTIONS, 'action')
                params = step.get('with')
                require(type(params) is dict, 'action-options')
                if action == CHECKOUT:
                    require(params.get('persist-credentials') == 'false'
                            and set(params) <= {'repository', 'ref', 'path', 'persist-credentials'},
                            'checkout')
                continue
            body = step['run']
            require(type(body) is str and body.strip() and 'with' not in step, 'run')
            require(not RUN_DENY.search(body), 'inline-context')
            pinned = step.get('name') in PINNED_STEPS or step.get('id') in PINNED_PRODUCERS
            step['run'] = hashlib.sha256(body.encode()).hexdigest() if pinned else None
    return obj


def validate(raw, policy, frozen=None):
    require(set(raw) == set(policy) == set(FILES), 'workflow-set')
    counts = {'workflows': 0, 'jobs': 0, 'steps': 0, 'checkouts': 0,
              'uploads': 0, 'actions': 0, 'run': 0, 'pinned_run': 0}
    for name in FILES:
        try:
            view = project(name, parse(raw[name]))
            require(view == policy[name], 'configuration-drift')
            if frozen is not None:
                require(hashlib.sha256(raw[name]).hexdigest() == frozen[name], 'revision-drift')
        except Deny as exc:
            raise Deny(name + ' ' + str(exc)) from exc
        counts['workflows'] += 1
        for job in view['jobs'].values():
            counts['jobs'] += 1
            for step in job['steps']:
                counts['steps'] += 1
                counts['checkouts'] += step.get('uses') == CHECKOUT
                counts['uploads'] += step.get('uses') == UPLOAD
                counts['actions'] += 'uses' in step
                counts['run'] += 'run' in step
                counts['pinned_run'] += bool(step.get('run'))
    return counts


def freeze_table(path):
    pairs = [re.fullmatch(r'([0-9a-f]{64})  ([A-Za-z0-9-]+\.yml)', line)
             for line in regular(path).decode('ascii').splitlines()]
    require(len(pairs) == len(FILES) and all(pairs), 'freeze-format')
    table = {m[2]: m[1] for m in pairs}
    require(set(table) == set(FILES), 'freeze-set')
    return table


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root', type=Path, default=ROOT)
    ap.add_argument('--frozen', type=Path, help='independent seven-file release review manifest')
    args = ap.parse_args()
    try:
        result = validate(files(args.root), json.loads(regular(HERE / 'policy.json')),
                          freeze_table(args.frozen) if args.frozen else None)
    except Deny as exc:
        sys.exit('CI boundary DENY ' + str(exc))
    except (OSError, TypeError, RecursionError, ValueError, KeyError):
        sys.exit('CI boundary DENY invalid inputs')
    print('CI boundary PASS', 'frozen' if args.frozen else 'configuration',
          json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
