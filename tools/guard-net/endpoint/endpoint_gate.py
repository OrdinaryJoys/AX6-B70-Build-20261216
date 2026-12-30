# SPDX-License-Identifier: GPL-2.0-only
"""Local pre-transfer gate for a trusted endpoint broker. No transport, paths or logs.

Create a separate Broker for each authenticated subject, with prebound sinks.
Only the trusted, isolated policy owner calls install(), issue() and freeze().
No method accepts an external record, destination, path or secret from the wire.
The integration owner must provide trusted provenance for the catalog and the
opened descriptor. Callbacks accept one immutable byte string, never a path.
"""
from typing import NamedTuple
import hashlib
import hmac
import os
import re
import secrets
import stat
import threading
import time


MAX_RECORDS = 256
MAX_PENDING = 32
MAX_TTL_MS = 30_000
LIMITS = {"upload": 4 * 1024 * 1024, "paste": 128 * 1024, "agent": 128 * 1024}
_ID = re.compile(r"[a-z][a-z0-9_-]{0,47}")
_LABELS = ("public", "work", "restricted", "credential", "unknown")


def _now():
    if hasattr(time, "CLOCK_BOOTTIME"):
        return time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    return time.monotonic_ns()


def _id(value):
    return type(value) is str and _ID.fullmatch(value) is not None


class Record(NamedTuple):
    alias: str
    label: str
    action: str
    destination: str
    size: int
    digest: bytes  # SHA-256 of the exact immutable snapshot, from trusted staging.

    def __repr__(self):
        return "<Record redacted>"


def _route(action, target):
    return type(action) is str and action in LIMITS and _id(target)


def _validate(items, sinks):
    if type(items) is not tuple or not 0 < len(items) <= MAX_RECORDS:
        return None
    result = {}
    labels = {}
    for r in items:
        if (type(r) is not Record or not _id(r.alias) or r.alias in result
                or type(r.label) is not str or r.label not in _LABELS
                or not _route(r.action, r.destination)
                or (r.action, r.destination) not in sinks
                or type(r.size) is not int or not 0 < r.size <= LIMITS[r.action]
                or type(r.digest) is not bytes or len(r.digest) != 32
                or labels.setdefault(r.digest, r.label) != r.label):
            return None
        result[r.alias] = r
    return result


def _read_once(fd, size):
    # A trusted adapter owns fd and keeps it open throughout. Never interpret an
    # untrusted integer as an index into a privileged process' descriptor table.
    if type(fd) is not int or fd < 3:
        return None
    dup = os.dup(fd)
    try:
        def attrs():
            st = os.fstat(dup)
            if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1
                    or st.st_size != size or st.st_mode & 0o022):
                return None
            return st.st_dev, st.st_ino, st.st_mtime_ns, st.st_ctime_ns
        before = attrs()
        if before is None:
            return None
        data = os.pread(dup, size + 1, 0)
        return data if attrs() == before else None
    finally:
        os.close(dup)


class Broker:
    """Single-process authorization. A replacement process must start frozen."""

    def __init__(self, sinks):
        if (type(sinks) is not dict or not 0 < len(sinks) <= MAX_PENDING
                or not all(type(k) is tuple and len(k) == 2 and _route(*k)
                           and callable(fn) for k, fn in sinks.items())):
            raise ValueError("invalid sink registry")
        self._pid = os.getpid()
        self._lock = threading.Lock()
        self._sinks = sinks.copy()
        self._epoch = 0
        self._busy = False
        self._pending = {}
        self._records = {}

    def _lockdown(self):
        self._pending.clear()
        self._records.clear()

    def freeze(self):
        """Retire outstanding tickets. False means in-flight or wrong process."""
        if os.getpid() != self._pid:
            return False
        with self._lock:
            self._lockdown()
            return not self._busy

    def install(self, epoch, records):
        """Trusted controller only. A rejected update leaves the broker closed."""
        if os.getpid() != self._pid:
            return False
        with self._lock:
            self._lockdown()
            if (type(epoch) is not int or not self._epoch < epoch < 2**63
                    or self._busy):
                return False
            self._epoch = epoch
            checked = _validate(records, self._sinks)
            if not checked:
                return False
            self._records = checked
            return True

    def issue(self, alias, ttl_ms=5000):
        """Trusted per-operation consent. Never make this a remote API."""
        if os.getpid() != self._pid or not _id(alias):
            return None
        if type(ttl_ms) is not int or not 0 < ttl_ms <= MAX_TTL_MS:
            return None
        with self._lock:
            r = self._records.get(alias)
            if (self._busy or not r or r.label not in ("public", "work")
                    or (r.label == "work" and r.action != "upload")):
                return None
            now = _now()
            for key, (_, _, end) in tuple(self._pending.items()):
                if end <= now:
                    del self._pending[key]
            if len(self._pending) >= MAX_PENDING:
                return None
            ticket = secrets.token_bytes(32)
            if ticket in self._pending:
                return None
            self._pending[ticket] = r, self._epoch, now + ttl_ms * 1_000_000
            return ticket

    def file(self, ticket, fd):
        return self._transfer(ticket, fd, True)

    def buffer(self, ticket, data):
        return self._transfer(ticket, data, False)

    def _transfer(self, ticket, source, is_file):
        if os.getpid() != self._pid or type(ticket) is not bytes or len(ticket) != 32:
            return "DENY"
        with self._lock:
            grant = self._pending.pop(ticket, None)
            if not grant or self._busy:
                return "DENY"
            r, epoch, deadline = grant
            if _now() >= deadline or (r.action == "upload") != is_file:
                return "DENY"
            self._busy = True
        accepted = False
        started = False
        try:
            data = _read_once(source, r.size) if is_file else source
            if (type(data) is not bytes or len(data) != r.size
                    or not hmac.compare_digest(hashlib.sha256(data).digest(), r.digest)):
                return "DENY"
            with self._lock:
                if (self._epoch != epoch or self._records.get(r.alias) is not r
                        or _now() >= deadline):
                    return "DENY"
                sink = self._sinks[(r.action, r.destination)]
                started = True
            # A concurrent freeze reports pending until the callback settles.
            accepted = sink(data) is True
        except Exception:
            # Never echo application exceptions, source material or identifiers.
            pass
        finally:
            with self._lock:
                self._busy = False
                if started and not accepted:
                    self._lockdown()
        if not started:
            return "DENY"
        return "HANDED_OFF" if accepted else "HOLD"
