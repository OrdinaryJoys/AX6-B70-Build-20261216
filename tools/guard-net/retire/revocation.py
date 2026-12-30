# SPDX-License-Identifier: GPL-2.0-only
"""Offline, additive R9 adapter. There is intentionally no grant or hardware success API.

Inputs come only from independent trusted local adapters. The caller must
verify signed generations, identity bindings, route coverage, membership
source freshness and the external anti-rollback anchor. No live credentials,
controller commands, network targets or NSS/device writes are accepted here.
"""
from dataclasses import dataclass
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import stat
import tempfile

if __package__:
    from .retirement import Retirement, Receipt, SoftwareFlow
else:
    from retirement import Retirement, Receipt, SoftwareFlow


class Hold(Exception):
    """Deny must stay in effect. The caller must verify it independently."""


def require(condition, reason):
    if not condition:
        raise Hold(reason)


def data(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def digest(value):
    return hashlib.sha256(data(value)).hexdigest()


def positive(value):
    return type(value) is int and 0 < value < 2**63


def _no_duplicates(rows):
    obj = dict(rows)
    require(len(obj) == len(rows), 'ambiguous member snapshot')
    return obj


def revoked(raw, binding, challenge, floor):
    """Check normalized, authenticated adapter output. Never parse user replies.

    revision is the adapter's durable monotonic control record, not a claim
    about a particular upstream controller implementation.
    """
    require(type(raw) is bytes and 0 < len(raw) <= 2048, 'member snapshot size')
    require(type(challenge) is bytes and len(challenge) == 32 and positive(floor), 'checkpoint')
    try:
        obj = json.loads(raw.decode('ascii'), object_pairs_hook=_no_duplicates)
    except (ValueError, RecursionError):
        raise Hold('invalid member snapshot') from None
    require(type(obj) is dict and positive(obj.get('revision')), 'revision')
    revision = obj['revision']
    require(revision > floor, 'stale control record')
    expected = dict(network=binding.network, node=binding.node, fingerprint=binding.identity,
                    challenge=challenge.hex(), revision=revision, authorized=False, current=True)
    require(obj.keys() == expected.keys() and all(
        type(obj[k]) is type(v) and obj[k] == v for k, v in expected.items()), 'member not confirmed')
    return revision


@dataclass(frozen=True)
class Mapping:
    """One established original TCP leg and its actual SNAT return endpoint."""
    flow: SoftwareFlow
    translated_ip: str
    translated_port: int
    serial: int

    def key(self):
        f = self.flow
        return [f.family, f.sport, f.identity.hex(), self.translated_ip,
                self.translated_port, self.serial]


@dataclass(frozen=True)
class Destroy:
    """Raw destroy evidence, separate from independent residency observations."""
    attempt: str
    firmware: int
    serial: int
    family: int
    flow_digest: str
    reply: str


def _private(st, regular):
    require(st.st_uid == os.geteuid() and st.st_mode & 0o077 == 0, 'ownership')
    if regular:
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, 'file')
    else:
        require(stat.S_ISDIR(st.st_mode), 'directory')


class Session:
    """One private directory per independently provisioned member.

    All writers, including the deny barrier owner, must participate in the
    same outer site transaction. An existing PENDING record is never a grant.
    Recovery restarts all proofs with a new challenge. If the inventory was
    lost or changed, retain the tombstone for independent reconciliation.
    """
    def __init__(self, folder, binding, before, after, floor, firmware):
        require(positive(floor) and positive(firmware), 'checkpoint')
        self.tx = Retirement(binding, before, after)
        self.binding = binding
        self.floor = floor
        self.firmware = firmware
        self.anchor = digest([binding.network, binding.node, binding.identity, binding.alias,
                              binding.checkpoint, self.tx.policy, floor, firmware])
        self.directory = Path(folder)
        self.attempt = secrets.token_hex(32)
        self.record = self.directory / 'pending'
        self._fd = None
        self._good = False
        self._last = None
        self._inventory = None
        self._seen = None
        self._revision = None
        self._tags = {}

    def __enter__(self):
        require(self._fd is None and self._last is None, 'one use')
        _private(self.directory.lstat(), False)
        self._fd = os.open(self.directory / 'lock',
                           os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            _private(os.fstat(self._fd), True)
            fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            previous = self._read()
            if previous is not None:
                require(previous['anchor'] == self.anchor, 'unresolved prior operation')
                self._inventory = previous['inventory']
                self._revision = previous['revision']
            self._last = previous
            self._write('begin')
            self._good = True
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *_):
        self._good = False
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None

    def _read(self):
        try:
            fd = os.open(self.record, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return None
        try:
            st = os.fstat(fd)
            _private(st, True)
            require(0 < st.st_size <= 1024, 'tombstone size')
            raw = os.read(fd, 1025)
            obj = json.loads(raw, object_pairs_hook=_no_duplicates)
            require(type(obj) is dict and set(obj) == {
                'status', 'anchor', 'attempt', 'revision', 'inventory', 'phase'}, 'tombstone')
            require(raw == data(obj) and obj['status'] == 'PENDING', 'state')
            require(obj['phase'] in ('begin','barrier','member','inventory','drained','observed','confirm'),
                    'phase')
            for k in ('anchor','attempt','inventory'):
                h = obj[k]
                if k == 'inventory' and h is None:
                    continue
                require(type(h) is str and len(h) == 64 and
                        all(c in '0123456789abcdef' for c in h), 'digest')
            require(obj['revision'] is None or positive(obj['revision']), 'revision')
            require(obj['phase'] in ('begin','barrier') or obj['revision'] is not None,
                    'missing revision')
            require(obj['phase'] in ('begin','barrier','member') or obj['inventory'] is not None,
                    'missing inventory')
            return obj
        finally:
            os.close(fd)

    def _write(self, phase):
        require(self._read() == self._last, 'journal drift')
        row = dict(status='PENDING', anchor=self.anchor, attempt=self.attempt,
                   inventory=self._inventory, revision=self._revision, phase=phase)
        with tempfile.NamedTemporaryFile(dir=self.directory, delete=False) as new:
            try:
                new.write(data(row))
                new.flush()
                os.fsync(new.fileno())
                os.replace(new.name, self.record)
                fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
            finally:
                Path(new.name).unlink(missing_ok=True)
        require(self._read() == row, 'journal readback')
        self._last = row

    def _map(self, mappings):
        require(type(mappings) is tuple and 2 <= len(mappings) <= 128, 'inventory')
        keys = []
        endpoints = set()
        routes = {row[0]: row for row in self.tx.routes}
        for m in mappings:
            require(type(m) is Mapping and type(m.flow) is SoftwareFlow, 'mapping')
            f = m.flow
            require(type(f.family) is int and f.family in routes and positive(f.sport)
                    and f.sport <= 65535 and type(f.identity) is bytes
                    and len(f.identity) == 4, 'source')
            require(type(m.translated_ip) is str and len(m.translated_ip) <= 45
                    and '%' not in m.translated_ip, 'SNAT address')
            a = ipaddress.ip_address(m.translated_ip)
            require(a.version == f.family and not (a.is_unspecified or a.is_multicast or a.is_loopback)
                    and str(a) == m.translated_ip, 'SNAT family')
            endpoint = (m.translated_ip, m.translated_port)
            require(positive(m.translated_port) and m.translated_port <= 65535
                    and endpoint not in endpoints, 'SNAT port')
            endpoints.add(endpoint)
            require(positive(m.serial) and m.serial <= 0xffffffff and m.serial not in self._tags,
                    'ECM correlation')
            route = [x.decode('ascii') if type(x) is bytes else x for x in routes[f.family]]
            tag = digest([self.anchor, route, m.key()])
            self._tags[m.serial] = (f.family, tag)
            keys.append(tag)
        inventory = digest(sorted(keys))
        require(self._inventory in (None, inventory), 'changed inventory')
        self._inventory = inventory

    def advance(self, phase, collect):
        """A trusted callback returns the current phase's evidence, under lock.

        The SNAT inventory is not inferred from counters. collect must check
        both original and reply tuples and only delete exact pre-registered
        records. This module never issues a controller or netfilter command.
        """
        require(self._good, 'inactive')
        self._good = False
        challenge = self.tx.challenge()
        require(challenge is not None and challenge[1] == phase, 'out of order')
        nonce = challenge[0]
        require(self._read() == self._last, 'journal drift')
        e = collect(nonce)
        require(type(e) is tuple, 'evidence')
        if phase in ('member', 'confirm'):
            require(len(e) == (1 if phase == 'member' else 4), 'member receipt')
            revision = revoked(e[-1], self.binding, nonce, self.floor)
            require(self._revision in (None, revision), 'member drift')
            self._revision = revision
            e = e[:-1] + (self.binding, False, True)
        if phase == 'inventory':
            require(len(e) == 4, 'inventory evidence')
            self._map(e[2])
            self._seen = e[2]
            e = e[:2] + (tuple(m.flow for m in e[2]), e[3])
        elif phase == 'drained':
            require(len(e) == 3 and e[0] == self._seen, 'mapping drift')
            self._map_seen(e[0])
            e = (tuple(m.flow for m in e[0]),) + e[1:]
        require(self.tx.advance(Receipt(nonce, phase, e)), 'proof rejected')
        self._write(phase)
        self._good = True

    def _map_seen(self, mappings):
        # Recompute to exclude bool/int aliases and swapped NAT endpoints.
        self._tags = {}
        self._map(mappings)

    def software(self):
        try:
            if self._good and self._read() != self._last:
                self._good = False
            if (self._good and self._last['phase'] == 'confirm'
                    and self.tx.status() == 'LAB_SOFTWARE_ONLY'):
                return 'LAB_SOFTWARE_ONLY'
        except (OSError, ValueError, RecursionError, Hold):
            self._good = False
        return 'PENDING'

    def correlation(self, serial):
        require(self._good and self._last['phase'] in ('inventory','drained','observed','confirm')
                and positive(serial) and serial in self._tags, 'not registered')
        family, tag = self._tags[serial]
        return self.attempt, self.firmware, serial, family, tag

    def nss_evidence(self, replies, absence, stopped):
        """Classify a single synchronized *model* batch. No hardware clearance.

        The three evidence streams must come from distinct trusted observers.
        No result authorizes restoring a grant, even when every proof agrees.
        """
        if self.software() != 'LAB_SOFTWARE_ONLY':
            return 'PENDING'
        expected = {self.correlation(k) for k in self._tags}
        if not all(type(stream) is tuple and len(stream) == len(expected)
                   for stream in (replies, absence, stopped)):
            return 'PENDING'
        for stream, label in ((replies, 'ACK'), (absence, 'ABSENT'), (stopped, 'STOPPED')):
            seen = set()
            for event in stream:
                if type(event) is not Destroy:
                    return 'PENDING'
                key = (event.attempt, event.firmware, event.serial, event.family, event.flow_digest)
                if tuple(map(type, key)) != (str, int, int, int, str) or key not in expected or key in seen:
                    return 'PENDING'
                seen.add(key)
                if type(event.reply) is not str or event.reply != label:
                    return 'PENDING'
        return 'MODEL_CONSISTENT' if self.software() == 'LAB_SOFTWARE_ONLY' else 'PENDING'
