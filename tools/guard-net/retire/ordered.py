# SPDX-License-Identifier: GPL-2.0-only
"""Strict, offline sequencing for R9 + retire10. No controller, device or grant API.

One trusted coordinator owns the Session. It must retain the deny barrier and
the external anchor across all failures. Producers authenticate and serialize
their own observations on the same boot clock. Never trust a client-supplied
nonce, timestamp, raw result or statement of a callback state transition.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import os
import secrets
import threading
import time

if __package__:
    from .revocation import Destroy, Hold, Session, _private, positive, require
else:
    from revocation import Destroy, Hold, Session, _private, positive, require


def clock_ns():
    return time.clock_gettime_ns(getattr(time, 'CLOCK_BOOTTIME', time.CLOCK_MONOTONIC))


@dataclass(frozen=True)
class Sample:
    """Normalized observer record, not a wire format.

    qualified means the exact pending destroy callback accepted this reply
    (not merely a matching serial or an unsolicited flush), or an independent
    residency or endpoint probe completed for the requested observation.
    """
    token: bytes
    sampled_ns: int
    result: Destroy
    qualified: bool


_SEQUENCE = ('barrier', 'member', 'inventory', 'arm', 'drained', 'ACK',
             'ABSENT', 'STOPPED', 'observed', 'confirm')


class OrderedSession:
    """A stricter model on top of Session. All failures require a new attempt.

    arm must finish registering observations before any destroy/deletion.
    The drained callback initiates exact removals and verifies software drain.
    ACK may be received asynchronously during drained. Its registered batch
    is fetched after drained. ABSENT and STOPPED are independent later probes.
    Callbacks are synchronous here; their own deadlines must bound all I/O.
    """
    def __init__(self, folder, binding, before, after, floor, firmware):
        self._s = Session(folder, binding, before, after, floor, firmware)
        self._owner = None
        self._busy = False
        self._invalid = False
        self._step = 0
        self._batches = []
        self._keys = {}
        self._registered = None
        self._start = None

    @property
    def policy(self):
        return self._s.tx.policy

    @property
    def epoch(self):
        return self._s.tx.epoch

    @property
    def routes(self):
        return self._s.tx.routes

    def _owned(self):
        return self._owner == (os.getpid(), threading.current_thread())

    def __enter__(self):
        if self._owner is not None or self._invalid:
            self._invalid = True
            raise Hold('single owner, single attempt')
        self._owner = (os.getpid(), threading.current_thread())
        try:
            self._s.__enter__()
            self._live()
            return self
        except BaseException:
            self.__exit__()
            raise

    def __exit__(self, *_):
        self._invalid = True
        require(self._owned() and not self._busy, 'owner must close outside a callback')
        self._s.__exit__()

    def _live(self, *, collecting=False, journal=True):
        s = self._s
        require(self._owned() and not self._invalid and s._good is (not collecting) and s._fd is not None, 'inactive')
        locked = os.fstat(s._fd)
        _private(s.directory.lstat(), False)
        _private(locked, True)
        require(os.path.samestat(locked, (s.directory / 'lock').lstat()), 'lock replaced')
        if journal:
            require(s._read() == s._last, 'journal drift')
        require(s.tx.challenge() is not None or s.tx.status() == 'LAB_SOFTWARE_ONLY', 'expired')

    @contextmanager
    def _phase(self, name, *, internal_journal=False):
        if self._busy:
            self._invalid = True
            raise Hold('reentrant phase')
        self._busy = True
        try:
            self._live(journal=not internal_journal)
            require(type(name) is str and self._step < len(_SEQUENCE)
                    and name == _SEQUENCE[self._step], 'out of order')
            yield
            self._live(journal=not internal_journal)
            self._step += 1
        except BaseException:
            self._invalid = True
            raise
        finally:
            self._busy = False

    def advance(self, name, collect):
        """Collect R9/retire10 software evidence in the prescribed order."""
        # Session.advance already reads before collection, before replacement
        # and on readback. Additional lock and clock checks do not need I/O
        # on the pending record at every nested boundary.
        with self._phase(name, internal_journal=True):
            require(name in ('barrier', 'member', 'inventory', 'drained', 'observed', 'confirm'),
                    'not a software phase')

            def guarded(nonce):
                if name == 'drained':
                    self._start = clock_ns()
                evidence = collect(nonce)
                self._live(collecting=True, journal=False)
                return evidence

            self._s.advance(name, guarded)
            if name == 'inventory':
                self._keys = {m.serial: self._s.correlation(m.serial) for m in self._s._seen}

    def arm(self, register):
        """Bind the observer before destructive work. No hardware command is issued here."""
        with self._phase('arm'):
            self._registered = secrets.token_bytes(32)
            require(register(self._registered, tuple(self._keys.values())) is True, 'registration')

    def receive(self, channel, collect):
        """Consume exactly one complete registered or freshly challenged batch."""
        with self._phase(channel):
            require(channel in ('ACK', 'ABSENT', 'STOPPED'), 'not an observation phase')
            token = self._registered if channel == 'ACK' else secrets.token_bytes(32)
            begin = self._start if channel == 'ACK' else clock_ns()
            rows = collect(token, tuple(self._keys.values()))
            end = clock_ns()
            require(type(rows) is tuple and len(rows) == len(self._keys), 'incomplete batch')
            seen = set()
            for row in rows:
                require(type(row) is Sample and type(row.token) is bytes and row.token == token
                        and positive(row.sampled_ns) and begin <= row.sampled_ns <= end
                        and row.qualified is True and type(row.result) is Destroy, 'unqualified observation')
                r = row.result
                require(type(r.reply) is str and r.reply == channel and positive(r.serial)
                        and positive(r.firmware) and type(r.family) is int
                        and type(r.attempt) is str and type(r.flow_digest) is str
                        and r.serial not in seen and self._keys.get(r.serial) ==
                        (r.attempt, r.firmware, r.serial, r.family, r.flow_digest), 'destroy mismatch')
                seen.add(r.serial)
            self._batches.append(tuple(row.result for row in rows))

    def status(self):
        """Read a bounded software model classification. No result permits a grant."""
        if self._invalid or self._busy or self._step != len(_SEQUENCE):
            return 'PENDING'
        try:
            # Session.nss_evidence independently checks the journal at both ends.
            self._live(journal=False)
            if self._s.nss_evidence(*self._batches) == 'MODEL_CONSISTENT':
                self._live(journal=False)
                return 'MODEL_CONSISTENT'
        except (Hold, OSError, ValueError, RecursionError):
            pass
        self._invalid = True
        return 'PENDING'
