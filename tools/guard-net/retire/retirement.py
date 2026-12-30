# SPDX-License-Identifier: GPL-2.0-only
"""Trusted offline retirement coordinator; no controller, file or netlink access.

The signed policies and independent member-to-principal mapping must already
have been checked by the host. Receipts only enter through trusted adapters.
Never serialize an event from a client directly into this API. The only
positive result concerns a bounded, simulated software path.
"""
from dataclasses import dataclass
from hashlib import sha256
import re
import secrets
import threading
import time


def _valid_hex(x, size):
    return type(x) is str and len(x) == size and bool(re.fullmatch('[0-9a-f]+', x)) and int(x, 16) != 0


def remote_removed(before, after, member='member'):
    """Compare already compiled canonical policies. A strict single-member diff."""
    if not all(type(p) is bytes and 0 < len(p) <= 24576 and p.endswith(b'\n') for p in (before, after)):
        return False
    if type(member) is not str or member == 'lo' or not re.fullmatch('[a-z][a-z0-9_-]{0,23}', member):
        return False
    rows = before.split(b'\n')
    head = rows[0].split(b' ')
    if (len(head) != 7 or head[0] != b'AX6NET1' or not re.fullmatch(b'[1-9][0-9]{0,8}', head[1])
            or int(head[1]) >= 999999999):
        return False
    matched = 0
    service = 0
    for i, row in enumerate(rows[1:], 1):
        fields = row.split(b' ')
        if len(fields) == 8 and fields[0] == b'D':
            if fields[1] == member.encode('ascii'):
                if fields[2:4] != [b'remote', b'active']:
                    return False
                matched += 1
                fields[3] = b'revoked'
                rows[i] = b' '.join(fields)
            if fields[2:4] == [b'service', b'active']:
                service += 1
    head[1] = str(int(head[1]) + 1).encode('ascii')
    rows[0] = b' '.join(head)
    return matched == 1 and service == 1 and b'\n'.join(rows) == after


@dataclass(frozen=True)
class Binding:
    network: str   # Controller network ID
    node: str      # Member address
    identity: str  # Trusted public-identity fingerprint
    alias: str     # Signed inventory key
    checkpoint: str  # Trusted current policy digest


@dataclass(frozen=True)
class SoftwareFlow:
    family: int
    sport: int
    identity: bytes  # opaque CTA_ID bytes, with the bound tuple in this generation


@dataclass(frozen=True)
class Receipt:
    token: bytes
    phase: str
    evidence: tuple


_STEPS = ('barrier', 'member', 'inventory', 'drained', 'observed', 'confirm')


def _flow_set(items):
    if type(items) is not tuple or not 2 <= len(items) <= 128:
        return False
    if not all(type(f) is SoftwareFlow and type(f.family) is int and f.family in (4, 6)
               and type(f.sport) is int and 1 <= f.sport <= 65535
               and type(f.identity) is bytes and len(f.identity) == 4 for f in items):
        return False
    return ({f.family for f in items} == {4, 6} and
            len({(f.family, f.sport) for f in items}) == len(items))


class Retirement:
    """Receipt ordering and freshness for one exclusive trusted lab operation.

    A failed attempt can never become a successful one. Maintain the barrier
    outside this object through reboot/failure. Restart with a fresh challenge.
    The host must retain a pending tombstone before invoking the first step.
    """

    def __init__(self, binding, before, after):
        if (type(binding) is not Binding or not _valid_hex(binding.network, 16)
                or not _valid_hex(binding.node, 10) or not _valid_hex(binding.identity, 64)
                or not _valid_hex(binding.checkpoint, 64)
                or not remote_removed(before, after, binding.alias)
                or sha256(before).hexdigest() != binding.checkpoint):
            raise ValueError('binding or policy')
        self.binding = binding
        self.policy = sha256(after).hexdigest()
        self.epoch = int(after.split(b' ', 2)[1])
        rows = [row.split() for row in after.splitlines() if row.startswith(b'D ')]
        m = next(d for d in rows if d[1] == binding.alias.encode('ascii'))
        s = next(d for d in rows if d[2] == b'service')
        self.routes = tuple((af, m[4], m[5], m[k], s[4], s[k], 'tcp', 8443, 0)
                            for af, k in ((4, 6), (6, 7)))
        self._flows = ()
        self._lock = threading.Lock()
        self._step = 0
        self._clock = getattr(time, 'CLOCK_BOOTTIME', time.CLOCK_MONOTONIC)
        self._deadline = time.clock_gettime_ns(self._clock) + 15_000_000_000
        self._nonce = secrets.token_bytes(32)

    def _alive(self):
        return self._step >= 0 and time.clock_gettime_ns(self._clock) < self._deadline

    def challenge(self):
        with self._lock:
            if not self._alive() or self._step >= len(_STEPS):
                return None
            return self._nonce, _STEPS[self._step]

    def status(self):
        with self._lock:
            if self._alive() and self._step == len(_STEPS):
                return 'LAB_SOFTWARE_ONLY'
            return 'PENDING'

    def _match(self, phase, e):
        if phase == 'barrier':
            return (len(e) == 3 and type(e[0]) is int and e[0] == self.epoch and
                    type(e[1]) is str and e[1] == self.policy and e[2] is True)
        if phase == 'member':
            return (len(e) == 3 and type(e[0]) is Binding and e[0] == self.binding
                    and e[1] is False and e[2] is True)
        if phase == 'inventory':
            if (len(e) != 4 or type(e[0]) is not str or e[0] != 'lab-software-only'
                    or type(e[1]) is not tuple or len(e[1]) != 2
                    or not _flow_set(e[2]) or e[3] is not True):
                return False
            if any(type(row) is not tuple or len(row) != len(route)
                   or any(type(v) is not type(ref) or v != ref
                          for v, ref in zip(row, route))
                   for row, route in zip(e[1], self.routes)):
                return False
            self._flows = e[2]
            return True
        if phase == 'drained':
            return (len(e) == 3 and _flow_set(e[0]) and set(e[0]) == set(self._flows)
                    and type(e[1]) is tuple and not e[1] and e[2] is True)
        if phase == 'observed':
            # Each flow carries independent old-request, old-reply and new-call observations.
            return (len(e) == len(self._flows) and
                    all(type(row) is tuple and len(row) == 4 and all(v is False for v in row[1:]) for row in e)
                    and _flow_set(tuple(row[0] for row in e))
                    and {row[0] for row in e} == set(self._flows))
        if phase == 'confirm':
            return (len(e) == 6 and type(e[0]) is str and e[0] == self.policy
                    and type(e[1]) is tuple and not e[1]
                    and e[2] is True and type(e[3]) is Binding and e[3] == self.binding
                    and e[4] is False and e[5] is True)
        return False

    def advance(self, receipt):
        """True acknowledges one receipt only. Check status separately."""
        with self._lock:
            success = False
            try:
                success = (self._alive() and self._step < len(_STEPS) and type(receipt) is Receipt
                           and type(receipt.token) is bytes and receipt.token == self._nonce
                           and type(receipt.phase) is str and receipt.phase == _STEPS[self._step]
                           and type(receipt.evidence) is tuple
                           and self._match(receipt.phase, receipt.evidence))
                if success:
                    self._nonce = secrets.token_bytes(32)
                    self._step += 1
                return success
            except Exception:
                success = False
                return False
            finally:
                if not success:
                    self._step = -1
