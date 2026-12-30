# SPDX-License-Identifier: GPL-2.0-only
"""One provisioned namespace, interface, static roster and single writer.

External adapters must be trusted and fixed before consuming any events.
A complete signed denial snapshot is required before and after each commit.
No release, member removal, inherited-table adoption or controller API.
"""
from dataclasses import dataclass
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import time

if __package__:
    from .zt_routed_gate import batch
else:
    from gate import batch

TABLE = 'ax6_multi_hold'
ABSENT = object()  # Only from an affirmative, complete namespace inventory.
HOOKS = (('input', 'iifname', 'saddr'), ('output', 'oifname', 'daddr'),
         ('forward', 'iifname', 'saddr'), ('forward', 'oifname', 'daddr'))


class Hold(Exception):
    """Keep external isolation active and recheck the entire snapshot."""


def require(value, reason):
    if not value:
        raise Hold(reason)


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def decode(blob):
    def strict(items):
        obj = dict(items)
        require(len(obj) == len(items), 'ambiguous JSON')
        return obj
    require(type(blob) is bytes and 0 < len(blob) <= 65536, 'missing or oversized')
    return json.loads(blob.decode('ascii'), object_pairs_hook=strict)


def positive(n):
    return type(n) is int and 0 < n < 2**63


def hx(s, n):
    return type(s) is str and len(s) == n and re.fullmatch('[0-9a-f]+', s) and int(s, 16)


@dataclass(frozen=True)
class Member:
    node: str
    fingerprint: str
    v4: str
    v6: str


def setup(device):
    batch(device, '192.0.2.1', '2001:db8::1')
    lines = [f'create table inet {TABLE}']
    for family in (4, 6):
        lines.append(f'add set inet {TABLE} denied{family} {{ type ipv{family}_addr; }}')
    for chain in ('input', 'output', 'forward'):
        lines.append(f'add chain inet {TABLE} {chain} {{ type filter hook {chain} priority -310; policy accept; }}')
    for chain, iface, direction in HOOKS:
        for version, field in ((4, 'ip'), (6, 'ip6')):
            lines.append(f'add rule inet {TABLE} {chain} {iface} "{device}" {field} {direction} @denied{version} counter drop')
    return ('\n'.join(lines)+'\n').encode('ascii')


def additions(members):
    require(type(members) in (list, tuple) and 1 <= len(members) <= 128, 'empty delta')
    for m in members:
        require(type(m) is Member, 'member')
        batch('ztlab', m.v4, m.v6)
    rows = []
    for family in (4, 6):
        values = ', '.join(m.v4 if family == 4 else m.v6 for m in members)
        rows.append(f'add element inet {TABLE} denied{family} {{ {values} }}')
    return ('\n'.join(rows)+'\n').encode('ascii')


def private(st, directory=False):
    require(st.st_uid == os.geteuid() and st.st_mode & 0o077 == 0, 'unsafe ownership or permissions')
    require(stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode) and st.st_nlink == 1, 'unsafe type')


def read_file(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    try:
        st = os.fstat(fd)
        private(st)
        require(0 < st.st_size <= 8192, 'journal size')
        raw = os.read(fd, 8193)
        require(len(raw) == st.st_size, 'short read')
        return raw
    finally:
        os.close(fd)


def write_file(path, raw):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        try:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
            os.replace(f.name, path)
            d = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
            try:
                os.fsync(d)
            finally:
                os.close(d)
        finally:
            Path(f.name).unlink(missing_ok=True)
    require(read_file(path) == raw, 'journal readback')


class Multi:
    """One explicit refresh per call. The caller owns a wider no-admission barrier.

    verify authenticates bytes against the independently pinned source.
    snapshot answers a fresh challenge with a complete monotonic deny set.
    cold proves isolation during a confirmed empty-table bootstrap. read and
    commit target the same provisioned namespace. Never obtain these functions
    or the roster from the input being classified.
    """
    def __init__(self, directory, network, device, roster, *, snapshot, verify, cold, read, commit):
        require(hx(network, 16) and type(roster) is tuple and 1 <= len(roster) <= 128, 'provisioning')
        for m in roster:
            require(type(m) is Member and hx(m.node, 10) and hx(m.fingerprint, 64), 'identity')
            batch(device, m.v4, m.v6)  # Pinned routed gate's canonical binding checks.
            require(ipaddress.ip_address(m.v6).ipv4_mapped is None and m.v4 != '255.255.255.255', 'address')
        for key in ('node', 'fingerprint', 'v4', 'v6'):
            require(len({getattr(m, key) for m in roster}) == len(roster), 'aliased binding')
        self.members = {m.node: m for m in sorted(roster, key=lambda m: m.node)}
        self.index = ({m.v4: m.node for m in roster}, {m.v6: m.node for m in roster})
        self.anchor = hashlib.sha256(encode([network, device, TABLE, [vars(m) for m in self.members.values()]])).hexdigest()
        self.device = device
        self.home = Path(directory).absolute()
        self.snapshot, self.verify, self.cold, self.read, self.commit = snapshot, verify, cold, read, commit

    def _names(self, names, empty=False):
        require(type(names) is list and len(names) <= len(self.members) and (empty or names), 'count')
        require(all(type(n) is str and n in self.members for n in names) and names == sorted(set(names)), 'membership')
        return frozenset(names)

    def _proof(self):
        token = secrets.token_hex(32)
        response = self.snapshot(token)
        require(type(response) is tuple and len(response) == 2, 'source')
        raw, proof = response
        require(type(raw) is bytes and 0 < len(raw) <= 8192 and type(proof) is bytes and 0 < len(proof) <= 4096
                and self.verify(raw, proof) is True, 'unverified source')
        obj = decode(raw)
        require(type(obj) is dict and positive(obj.get('epoch')), 'epoch')
        names = self._names(obj.get('members'))
        require(raw == encode(dict(purpose='ax6-deny-v1', anchor=self.anchor, challenge=token,
                                   current=True, epoch=obj['epoch'], members=sorted(names))), 'snapshot scope')
        return obj['epoch'], names

    def _journal(self, raw):
        if raw is None:
            return 0, frozenset(), frozenset()
        row = decode(raw)
        require(type(row) is dict and positive(row.get('epoch')), 'journal epoch')
        old = self._names(row.get('prior'), True)
        target = self._names(row.get('target'))
        require(old <= target and raw == self._record(row['epoch'], old, target), 'journal scope')
        return row['epoch'], old, target

    def _record(self, epoch, old, target):
        return encode(dict(status='PENDING', anchor=self.anchor, epoch=epoch,
                           prior=sorted(old), target=sorted(target)))

    def _state(self):
        blob = self.read()
        if blob is ABSENT:
            return None
        obj = decode(blob)
        require(type(obj) is dict and set(obj) == {'nftables'}, 'dump root')
        rows = obj['nftables']
        require(type(rows) is list and len(rows) == 15, 'partial dump')
        common = dict(family='inet', table=TABLE)
        members, chains, rules = {}, set(), []
        handles = set()
        for i, row in enumerate(rows):
            require(type(row) is dict and len(row) == 1, 'shape')
            (kind, item), = row.items()
            require(type(item) is dict, 'object')
            if i == 0:
                require(kind == 'metainfo' and set(item) == {'version','release_name','json_schema_version'}
                        and type(item['json_schema_version']) is int and item['json_schema_version'] == 1
                        and item['version'] == '1.1.6' and type(item['release_name']) is str, 'schema')
                continue
            handle = item.pop('handle', None)
            require(positive(handle), 'handle')
            if i == 1:
                require(kind == 'table' and item == dict(family='inet', name=TABLE), 'table')
                continue
            require(handle not in handles, 'duplicate handle')
            handles.add(handle)
            if kind == 'chain':
                hook = item.get('name')
                require(hook in ('input', 'output', 'forward') and hook not in chains
                        and encode(item) == encode(dict(common, name=hook, hook=hook, type='filter',
                                                       prio=-310, policy='accept')), 'chain')
                chains.add(hook)
            elif kind == 'set':
                values = item.pop('elem', None)
                require(type(values) is list and 0 < len(values) <= len(self.members), 'empty set')
                family = {'denied4': 4, 'denied6': 6}.get(item.get('name'))
                require(family and family not in members and item == dict(common, name=f'denied{family}',
                        type=f'ipv{family}_addr'), 'set')
                index = self.index[family == 6]
                require(all(type(ip) is str and ip in index for ip in values)
                        and len(set(values)) == len(values), 'unknown address')
                members[family] = frozenset(index[ip] for ip in values)
            elif kind == 'rule':
                expr = item.get('expr')
                require(type(expr) is list and len(expr) == 4 and type(expr[2]) is dict
                        and set(expr[2]) == {'counter'}, 'rule')
                count = expr[2]['counter']
                require(type(count) is dict and set(count) == {'packets', 'bytes'}
                        and all(type(v) is int and 0 <= v < 2**64 for v in count.values()), 'counter')
                count.clear()
                rules.append(item)
            else:
                raise Hold('unknown object')
        expected = []
        for hook, iface, direction in HOOKS:
            for family, proto in ((4, 'ip'), (6, 'ip6')):
                expected.append(dict(common, chain=hook, expr=[
                    {'match': dict(op='==', left={'meta': {'key': iface}}, right=self.device)},
                    {'match': dict(op='==', left={'payload': dict(protocol=proto, field=direction)},
                                   right=f'@denied{family}')},
                    {'counter': {}}, {'drop': None}]))
        require(encode(rules) == encode(expected) and len(chains) == 3 and set(members) == {4, 6}
                and members[4] == members[6], 'incomplete barrier')
        return members[4]

    def refresh(self):
        """Return an inspection result, never a grant. Raise Hold on all uncertainty."""
        try:
            private(self.home.lstat(), True)
            lock = self.home / 'lock'
            fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
            try:
                private(os.fstat(fd))
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return self._locked(fd, lock)
            finally:
                os.close(fd)
        except Exception as error:
            if isinstance(error, Hold):
                raise
            raise Hold('adapter or journal unavailable') from error

    def _locked(self, fd, lock):
        path = self.home / 'pending'
        owner = os.getpid()
        clock = getattr(time, 'CLOCK_BOOTTIME', time.CLOCK_MONOTONIC)
        deadline = time.clock_gettime_ns(clock) + 15_000_000_000
        raw = read_file(path)

        def check():
            require(os.getpid() == owner and os.path.samestat(os.fstat(fd), lock.lstat())
                    and read_file(path) == raw and time.clock_gettime_ns(clock) < deadline, 'drift')
            private(os.fstat(fd))
            private(self.home.lstat(), True)

        previous, prior, target = self._journal(raw)
        epoch, wanted = self._proof()
        require(epoch >= previous and target <= wanted and (epoch > previous or wanted == target), 'regression')
        live = self._state()
        if live is None:
            require(self.cold() is True, 'unverified bootstrap')
            old = frozenset()
        else:
            require(previous and live in (prior, target), 'partial or foreign readback')
            old = live
        check()
        intent = self._record(epoch, old, wanted)
        if intent != raw:
            write_file(path, intent)
            raw = intent
        if old != wanted:
            delta = [self.members[n] for n in sorted(wanted - old)]
            plan = (setup(self.device) if live is None else b'') + additions(delta)
            check()
            if live is None:
                require(self.cold() is True, 'bootstrap guard lost')
            check()
            require(self.commit(plan) is True, 'unconfirmed commit')
        require(self._state() == wanted, 'first readback')
        check()
        require(self._proof() == (epoch, wanted), 'authority drift')
        require(self._state() == wanted, 'last readback')
        if live is None:
            require(self.cold() is True, 'bootstrap guard lost')
        check()
        settled = self._record(epoch, wanted, wanted)
        if settled != raw:
            write_file(path, settled)
            raw = settled
        check()
        return epoch, tuple(sorted(wanted))
