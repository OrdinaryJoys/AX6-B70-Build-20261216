# SPDX-License-Identifier: GPL-2.0-only
"""Trusted integration point. It neither signs policies nor spawns shell commands.

The caller enforces a durable anti-rollback floor, independent of this journal.
Its writer and probe callbacks must be bounded, read back both IP families and
reject stale service observations. Startup after supervisor loss begins closed.
"""
from dataclasses import dataclass
from contextlib import contextmanager
import fcntl
import re
# Target CPython ships the standard SHA-2 backend. Avoid loading a
# second general-purpose crypto provider into the resident monitor.
try:
    from _sha2 import sha256
except ImportError:
    from hashlib import sha256
import os
from pathlib import Path
import stat
import tempfile


class JointHold(Exception):
    """No commit acknowledgement. Independently check the active packet policy."""


@dataclass(frozen=True)
class Ready:
    tag: str
    mode: str
    core_pid: int
    core_inc: int
    watchdog_pid: int
    dns_pid: int
    proxy_uid: int
    dns_uid: int
    resolver_ok: bool
    firewall_ok: bool
    # Defaults let an old adapter fail explicitly in _check, never downgrade.
    watchdog_inc: int = 0
    dns_inc: int = 0
    starts: tuple = ()
    pid_keys: tuple = ()
    scope: tuple = ()
    boot: str = ''


def _require(ok, cause):
    if not ok:
        raise JointHold(cause)


def _check(signal, tag, mode):
    _require(type(signal) is Ready and type(signal.tag) is str and signal.tag == tag
             and type(signal.mode) is str and signal.mode == mode, 'binding')
    pids = (signal.core_pid, signal.watchdog_pid, signal.dns_pid)
    _require(all(type(p) is int and 1 < p < 2**31 for p in pids) and len(set(pids)) == 3
             and type(signal.core_inc) is int and signal.core_inc > 0, 'process')
    def positive(row, count):
        return (type(row) is tuple and len(row) == count and
                all(type(n) is int and 0 < n < 2**64 for n in row))
    _require(positive((signal.core_inc, signal.watchdog_inc, signal.dns_inc), 3)
             and positive(signal.starts, 3) and positive(signal.scope, 4)
             and positive(signal.pid_keys, 6)
             and len(set(zip(signal.pid_keys[::2], signal.pid_keys[1::2]))) == 3
             and type(signal.boot) is str
             and re.fullmatch(r'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}', signal.boot),
             'incomplete lifetime')
    _require(type(signal.proxy_uid) is int and signal.proxy_uid == 51951
             and type(signal.dns_uid) is int and signal.dns_uid == 51952, 'identity')
    _require(signal.resolver_ok is True and signal.firewall_ok is True, 'health')
    return signal


def _owned(st):
    _require(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and
             st.st_nlink == 1 and not st.st_mode & 0o077, 'private file')


def _read(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        _owned(st)
        _require(0 < st.st_size <= 280, 'size')
        state = os.read(fd, 281)
        _require(len(state) == st.st_size, 'truncated')
        return state
    finally:
        os.close(fd)


def _write(path, body):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        try:
            tmp.write(body)
            tmp.flush()
            os.fsync(tmp.fileno())
            os.replace(tmp.name, path)
            fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


_BOUND = re.compile(
    rb'bound ([1-9][0-9]{0,8}) ([a-f0-9]{64}) ([a-f0-9]{64}) '
    rb'([a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}) '
    rb'([a-f0-9]{64})\n'
)


def _validate(generation, mode, batch):
    _require(type(generation) is int and 1 <= generation <= 999999999, 'generation')
    _require(type(mode) is str and mode in ('proxy', 'redirect'), 'mode')
    _require(type(batch) is bytes and 0 < len(batch) <= 1048576, 'batch')


def request_digest(generation, mode, batch, authorization):
    _validate(generation, mode, batch)
    _require(type(authorization) is str and re.fullmatch('[0-9a-f]{64}', authorization), 'authorization')
    return sha256(f'AX6-JOINT-2\n{generation}\n{mode}\n{authorization}\n'.encode() + batch).hexdigest()


def _service_digest(info):
    return sha256(('AX6-SERVICE-2\n' + '\n'.join(map(str, (
        info.tag, info.mode, info.core_pid, info.core_inc,
        info.watchdog_pid, info.dns_pid, info.proxy_uid, info.dns_uid,
        info.watchdog_inc, info.dns_inc, *info.starts, *info.pid_keys, *info.scope, info.boot
    ))) + '\n').encode()).hexdigest()


@contextmanager
def _locked(folder):
    path = Path(folder)
    st = path.lstat()
    _require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid() and
             not st.st_mode & 0o077, 'unsafe directory')
    fd = os.open(path/'joint.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        _owned(os.fstat(fd))
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as e:
            raise JointHold('busy') from e
        yield path/'receipt'
    finally:
        os.close(fd)


@contextmanager
def _compensate(hold):
    try:
        yield
    except BaseException as error:
        try:
            closed = hold() is True
        except BaseException:
            closed = False
        if not closed:
            raise JointHold('compensation unconfirmed') from None
        if isinstance(error, JointHold):
            raise
        raise JointHold('worker failed') from None


def joint(folder, generation, mode, batch, hold, restart, observe, open_gate, *,
          authorization=None, valid=None):
    """Apply one new, externally approved generation. Never replay a commit.

    The caller checks the signed authorization and durable floor independently.
    Pass its digest plus a fresh, bounded valid(digest) callback. Legacy calls
    can advance legacy heads only. A legacy receipt does not authorize recovery.
    Startup after power loss must start closed. A separate owner monitors leases.
    """
    _validate(generation, mode, batch)
    legacy = authorization is None and valid is None
    if legacy:
        request = sha256(b'AX6-JOINT-1\n' + mode.encode() + b'\n' + batch).hexdigest()
    else:
        request = request_digest(generation, mode, batch, authorization)
        _require(callable(valid), 'authority')
    pending = f'pending {generation} {request}\n'.encode()
    with _locked(folder) as record:
        current = _read(record)
        prior = _BOUND.fullmatch(current)
        _require(current in (f'head {generation-1}\n'.encode(), pending)
                 or (not legacy and prior and int(prior[1]) == generation-1), 'conflict')
        _require(hold() is True, 'hold unconfirmed')
        with _compensate(hold):
            _require(legacy or valid(authorization) is True, 'expired')
            _write(record, pending)
            import uuid
            tag = str(uuid.uuid4())
            _require(restart(tag, mode) is True, 'restart')
            initial = _check(observe(tag, mode), tag, mode)
            _require(_read(record) == pending, 'superseded')
            _require(legacy or valid(authorization) is True, 'expired')
            _require(open_gate(batch) is True, 'open unconfirmed')
            _require(_check(observe(tag, mode), tag, mode) == initial, 'service changed')
            _require(_read(record) == pending, 'superseded')
            _require(legacy or valid(authorization) is True, 'expired')
            if legacy:
                head = f'head {generation}\n'
            else:
                head = f'bound {generation} {request} {authorization} {tag} {_service_digest(initial)}\n'
            _write(record, head.encode())
            return True


def recover_only(folder, generation, mode, batch, hold, observe, confirm, *,
                 authorization, valid):
    """Acknowledge a still-live bound commit to a verified outer pending request.

    No restart, opening, or journal write is possible. confirm(batch) must
    independently compare the active rules, including any egress restrictions.
    Any ambiguity after taking the lock requests a verified closure.
    """
    request = request_digest(generation, mode, batch, authorization)
    with _locked(folder) as record, _compensate(hold):
        current = _read(record)
        bound = _BOUND.fullmatch(current)
        _require(bound and int(bound[1]) == generation and bound[2].decode() == request
                 and bound[3].decode() == authorization, 'conflict')
        tag = bound[4].decode()
        _require(valid(authorization) is True, 'expired')
        for _ in range(2):
            observed = _check(observe(tag, mode), tag, mode)
            _require(_service_digest(observed) == bound[5].decode(), 'service changed')
            _require(confirm(batch) is True, 'policy changed')
        _require(_read(record) == current, 'superseded')
        _require(valid(authorization) is True, 'expired')
        return True
