# SPDX-License-Identifier: GPL-2.0-only
"""Monotone denial adapter for a single provisioned ZeroTier network and interface.

No grants, shell, controller, credentials or hardware API. The site must
keep independently verified ingress and assignment isolation throughout
refresh and on failure, including across reboot. Trusted adapters alone
supply a complete, signed, replay-protected roster and namespace observations.
"""
from dataclasses import dataclass
import fcntl
# Target CPython ships the standard SHA-2 backend. Avoid loading a
# second general-purpose crypto provider into the resident monitor.
try:
    from _sha2 import sha256
except ImportError:
    from hashlib import sha256
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import time

TABLE = 'ax6_dynamic_hold'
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
    require(type(blob) is bytes and 0 < len(blob) <= 131072, 'missing or oversized')
    return json.loads(blob.decode('ascii'), object_pairs_hook=strict)


def positive(n):
    return type(n) is int and 0 < n < 2**63


def hx(s, n):
    return type(s) is str and len(s) == n and re.fullmatch('[0-9a-f]+', s) and int(s, 16)


@dataclass(frozen=True)
class Principal:
    node: str
    fingerprint: str


@dataclass(frozen=True)
class Observation:
    """A transient local readback. No caller may infer admission from this."""
    epoch: int
    denied_nodes: tuple
    blocked_v4: int
    blocked_v6: int
    reused_v4: int
    reused_v6: int
    state: str
    hardware: str = 'PENDING'

    def __bool__(self):
        return False


def _addr(value, family):
    require(type(value) is str and 0 < len(value) <= 45 and '%' not in value, 'address')
    ip = ipaddress.ip_address(value)
    require(ip.version == family and str(ip) == value and not (ip.is_unspecified or
            ip.is_multicast or ip.is_link_local or ip.is_loopback), 'noncanonical address')
    require((family == 4 and not ip.is_reserved and int(ip) >= 2**24)
            or (family == 6 and ip.ipv4_mapped is None and not ip.is_reserved), 'unsupported address')
    return value


def _addresses(values, family):
    require(type(values) is list and len(values) <= 256, 'address list')
    unique = {_addr(value, family) for value in values}
    require(values == sorted(unique), 'duplicate or unsorted aliases')
    return unique


def _controller(row):
    """Validate a signed identity observation from a complete controller index."""
    c=row['controller']
    require(type(c) is dict and set(c)=={'revision','authorized','lastAuthorizedTime',
            'lastDeauthorizedTime','gateway'} and positive(c['revision']),'controller revision')
    require(type(c['gateway']) is bool and type(c['authorized']) is bool and
            all(type(c[k]) is int and 0<=c[k]<2**63 for k in
                ('lastAuthorizedTime','lastDeauthorizedTime')), 'controller metadata')
    require(row['denied'] or c['authorized'], 'unheld withdrawn member')


def advance(before, after):
    """A fresh outer epoch may never mask a stale individual member."""
    require(not before['denied'] or after['denied'], 'denial removed')
    for key in ('history4','history6'):
        require(set(before[key]) <= set(after[key]), 'binding removed')
    if 'controller' not in before:
        return
    require('controller' in after,'source downgrade')
    a,b=before['controller'],after['controller']
    require(a['gateway']==b['gateway'] and all(b[k]>=a[k] for k in
            ('revision','lastAuthorizedTime','lastDeauthorizedTime')), 'controller regression')
    if a['revision']==b['revision']:
        require(a==b and all(before[k]==after[k] for k in ('v4','v6')), 'same revision drift')


def gateway(rows):
    """Legacy snapshots remain valid for adding drops, never for clearance."""
    local=[]
    for row in rows:
        require('controller' in row, 'missing controller evidence')
        _controller(row)
        c=row['controller']
        a,b=c['lastAuthorizedTime'],c['lastDeauthorizedTime']
        if row['denied']:
            require(not c['authorized'] and b>a, 'controller withdrawal pending')
        else:
            require(c['authorized'] and a>b, 'stale controller authorization')
        if c['gateway']:
            require(not row['denied'] and row['v4'] and row['v6'], 'missing gateway')
            local.append(row)
    require(len(local)==1, 'ambiguous gateway')
    return local[0]


def _device(name):
    require(type(name) is str and re.fullmatch('zt[a-z0-9]{1,13}', name), 'interface')
    return name


def _setup(device):
    _device(device)
    lines = [f'create table inet {TABLE}']
    for family in (4, 6):
        lines.append(f'add set inet {TABLE} denied{family} {{ type ipv{family}_addr; }}')
    for chain in ('input', 'output', 'forward'):
        lines.append(f'add chain inet {TABLE} {chain} {{ type filter hook {chain} priority -310; policy accept; }}')
    for chain, iface, direction in HOOKS:
        for version, field in ((4, 'ip'), (6, 'ip6')):
            lines.append(f'add rule inet {TABLE} {chain} {iface} "{device}" {field} {direction} @denied{version} counter drop')
    return ('\n'.join(lines)+'\n').encode('ascii')


def _add(delta):
    statements = []
    for family, addresses in zip((4, 6), delta):
        if addresses:
            text = ', '.join(sorted(_addr(a, family) for a in addresses))
            statements.append(f'add element inet {TABLE} denied{family} {{ {text} }}')
    return ''.join(line+'\n' for line in statements).encode('ascii')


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
        require(0 < st.st_size <= 131072, 'journal size')
        raw = os.read(fd, 131073)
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


class Dynamic:
    """Trusted site adapters are supplied once, never selected by a member.

    snapshot(challenge_hex) returns (canonical_bytes, authentication_bytes).
    verify(raw, proof) must be a pinned, independent verifier. protected()
    attests the continuous external barrier. read() returns nft JSON or the
    ABSENT singleton after confirmed absence. commit(plan) must atomically
    submit all lines to the same namespace. No callback can admit traffic.
    """
    def __init__(self, directory, network, device, principals, *, snapshot, verify, protected, read, commit):
        require(hx(network, 16) and type(principals) is tuple and 1 <= len(principals) <= 128, 'scope')
        for p in principals:
            require(type(p) is Principal and hx(p.node, 10) and hx(p.fingerprint, 64), 'identity')
        require(len({p.node for p in principals}) == len({p.fingerprint for p in principals})
                == len(principals), 'duplicate identity')
        self.device = _device(device)
        self.identities = tuple(sorted((p.node, p.fingerprint) for p in principals))
        self.anchor = sha256(encode([TABLE, network, device, self.identities])).hexdigest()
        self.home = Path(directory).absolute()
        self.snapshot, self.verify = snapshot, verify
        self.protected, self.read, self.commit = protected, read, commit

    def _members(self, rows):
        require(type(rows) is list and len(rows) == len(self.identities), 'partial roster')
        targets = [set(), set()]
        assigned = [set(), set()]
        conflicts = [set(), set()]
        revoked = []
        observed = 0
        for (node, identity), row in zip(self.identities, rows):
            require(type(row) is dict and set(row)-{'controller'} == {
                'node', 'fingerprint', 'denied', 'v4', 'v6', 'history4', 'history6'}, 'record')
            if 'controller' in row:
                _controller(row)
                observed += 1
            require(row['node'] == node and row['fingerprint'] == identity
                    and type(row['denied']) is bool, 'identity drift')
            if row['denied']:
                revoked.append(node)
            for i, family in enumerate((4, 6)):
                current = _addresses(row['v'+str(family)], family)
                known = _addresses(row['history'+str(family)], family)
                require(known and current <= known, 'incomplete history')
                conflicts[i].update(known & assigned[i])
                assigned[i].update(known)
                require(len(assigned[i]) <= 256, 'inventory limit')
                if row['denied']:
                    targets[i].update(known)
        require(observed in (0,len(rows)), "mixed roster versions")
        # An IP cannot prove which peer sent a packet. Quarantine all historical
        # collisions, even if both parties currently appear authorized.
        for i in (0, 1):
            targets[i].update(conflicts[i])
        return tuple(map(frozenset, targets)), tuple(revoked), tuple(map(len, conflicts))

    def _proof(self):
        token = os.urandom(32).hex()
        response = self.snapshot(token)
        require(type(response) is tuple and len(response) == 2, 'source')
        raw, proof = response
        require(type(raw) is bytes and 0 < len(raw) <= 65536 and type(proof) is bytes
                and 0 < len(proof) <= 4096 and self.verify(raw, proof) is True, 'unverified source')
        obj = decode(raw)
        require(type(obj) is dict and positive(obj.get('epoch')), 'epoch')
        epoch, rows = obj['epoch'], obj.get('members')
        require(raw == encode(dict(purpose='ax6-dynamic-deny-v1', anchor=self.anchor, challenge=token,
                                   current=True, epoch=epoch, members=rows)), 'snapshot scope')
        return epoch, rows, self._members(rows)

    def _record(self, epoch, rows, prior):
        raw = encode(dict(status='PENDING', anchor=self.anchor, epoch=epoch, members=rows,
                          prior=[sorted(group) for group in prior]))
        require(len(raw) <= 131072, 'journal too large')
        return raw

    def _journal(self, raw):
        if raw is None:
            return 0, [], None, None
        obj = decode(raw)
        require(type(obj) is dict and positive(obj.get('epoch')), 'journal epoch')
        rows, prior = obj.get('members'), obj.get('prior')
        target = self._members(rows)[0]
        require(type(prior) is list and len(prior) == 2, 'journal prior')
        prior = tuple(frozenset(_addresses(values, family)) for values, family in zip(prior, (4, 6)))
        require(all(a <= b for a,b in zip(prior, target))
                and raw == self._record(obj['epoch'], rows, prior), 'journal mismatch')
        return obj['epoch'], rows, prior, target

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
                values = item.pop('elem', [])
                require(type(values) is list and len(values) <= 256, 'set size')
                family = {'denied4': 4, 'denied6': 6}.get(item.get('name'))
                require(family and family not in members and item == dict(common, name=f'denied{family}',
                        type=f'ipv{family}_addr'), 'set')
                addresses = frozenset(_addr(ip, family) for ip in values)
                require(len(addresses) == len(values), 'duplicate element')
                members[family] = addresses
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
        require(encode(rules) == encode(expected) and len(chains) == 3
                and set(members) == {4, 6}, 'incomplete barrier')
        return members[4], members[6]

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

        require(self.protected() is True, 'external barrier unconfirmed')
        previous, history, prior, target = self._journal(raw)
        epoch, rows, (wanted, denied, conflicts) = self._proof()
        require(epoch > previous or (epoch == previous and rows == history), 'stale or changed epoch')
        for before, after in zip(history, rows):
            advance(before,after)
        live = self._state()
        if live is None:
            old = (frozenset(), frozenset())
        else:
            require(previous and live in (prior, target), 'foreign or partial table')
            old = live
        require(all(a <= b for a,b in zip(old, wanted)), 'set regression')
        check()
        intent = self._record(epoch, rows, old)
        if intent != raw:
            write_file(path, intent)
            raw = intent
        plan = (_setup(self.device) if live is None else b'') + _add(
            tuple(new - seen for new, seen in zip(wanted, old)))
        if plan:
            require(self.protected() is True, 'barrier drift')
            check()
            require(self.commit(plan) is True, 'commit unconfirmed')
        require(self._state() == wanted, 'first readback')
        check()
        require(self._proof()[:2] == (epoch, rows), 'authority drift')
        require(self._state() == wanted, 'last readback')
        require(self.protected() is True, 'barrier drift')
        check()
        settled = self._record(epoch, rows, wanted)
        if settled != raw:
            write_file(path, settled)
            raw = settled
        check()
        return Observation(epoch, denied, len(wanted[0]), len(wanted[1]), *conflicts,
                           'REVIEW_REQUIRED' if any(conflicts) else 'SOFTWARE_OBSERVED')
