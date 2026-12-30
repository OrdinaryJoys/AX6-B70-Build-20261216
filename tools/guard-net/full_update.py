# SPDX-License-Identifier: GPL-2.0-only
"""Optional Linux-only full publication for a trusted, single-threaded owner.

The caller holds the existing writer lock, starts closed, validates the signed
envelope and obtains reference dumps in an independent namespace. This helper
never authorizes a policy, accepts RPC, opens a service lease or retries. False
means unconfirmed, including when the kernel committed but readback failed.
"""
import ctypes as ct
import gc
import hashlib
import itertools
from nft_view import _GAP, _SLOT, identical as _identical
import json
import math
import os
import select
import signal
import socket
import stat
import struct
import time
from dataclasses import dataclass, field
from functools import lru_cache

# This build is for the pinned immutable REV-02 libnftables ABI.
LIB = '/usr/lib/libnftables.so.1.1.0'
PIN = 'ade9ced46828ef6092dac2a8dd4501efb2d940625cda277ce1d9ff04b162f153'
_PREFIX = (b'destroy table inet ax6_guard_net\n'
           b'destroy table bridge ax6_guard_l2\n'
           b'table inet ax6_guard_net {\n')
_LIST = (b'list table inet ax6_guard_net\n', b'list table bridge ax6_guard_l2\n')
_JSON = 1 << 4


def _hash(b):
    return hashlib.sha256(b).digest()


def _fingerprint(raw, *, copies=None):
    streams = raw if type(raw) is tuple else (raw,)
    if not all(streams) or sum(map(len,streams)) > 8 * 1024 * 1024:
        raise ValueError('dump size')
    # Only top-level runtime values produced by this compiler are volatile.
    # No recursive walk erasing security-relevant nested fields.
    state = {('inet', 'ax6_guard_net'): [], ('bridge', 'ax6_guard_l2'): []}
    if copies is not None:
        copies.update({k:[] for k in state})
        copies[None]=[]
    for row in itertools.chain.from_iterable(json.loads(blob)['nftables'] for blob in streams):
        (kind, obj), = row.items()
        if kind == 'metainfo':
            if copies is not None:
                copies[None].append(row)
            continue
        key = (obj.get('family'), obj.get('name' if kind == 'table' else 'table'))
        if key not in state:
            continue
        if kind not in ('table', 'rule', 'chain', 'set', 'counter'):
            raise ValueError('unsupported object')
        if copies is not None:
            copies[key].append({kind:obj.copy()})
        if type(obj.get('handle')) is int:
            del obj['handle']
        if kind == 'counter':
            for field in ('packets', 'bytes'):
                if type(obj.get(field)) is int:
                    del obj[field]
        state[key].append(row)
    for rows in state.values():
        if not rows or 'table' not in rows[0] or not any('rule' in r for r in rows):
            raise ValueError('missing table')
    # json.loads produces an acyclic tree. The filter only removes fields.
    return _hash(json.dumps(list(state.values()), separators=(',', ':'), check_circular=False).encode())


# Trusted reference compilation only. Serialize the exact scoped objects
# in the pinned library's order, replacing *only* top-level fields already
# excluded from the canonical digest. The live dump is never searched,
# stripped or normalized. Each byte outside these bounded numbers must
# match, including all set members, nested expressions and delimiters.
def _layout(copies):
    meta=copies.pop(None)
    if len(meta)!=1:
        return None
    views=[]
    for rows in copies.values():
        count=0
        for row in rows:
            (kind,obj),=row.items()
            for key in (('handle','packets','bytes') if kind=='counter' else ('handle',)):
                if type(obj.get(key)) is int:
                    obj[key]=_GAP
                    count+=1
        text=json.dumps({'nftables':meta+rows},check_circular=False).encode()+b'\n'
        parts=tuple(text.split(_SLOT))
        if count>32768 or len(parts)!=count+1:
            return None
        views.append(parts)
    return tuple(views)


@dataclass(frozen=True)
class Reference:
    batch: bytes
    tables: bytes
    _view: object = field(init=False,default=None,repr=False,compare=False)

    @classmethod
    def capture(cls, compiled, independent_dump):
        """Trusted caller binds each expected state to exact compiler output."""
        copies={}
        item=cls(_hash(compiled),_fingerprint(independent_dump,copies=copies))
        view=_layout(copies)
        if view is not None:
            object.__setattr__(item,'_view',(item.batch,item.tables,view))
        return item

    def matches(self,streams):
        if self._view is None:
            return _fingerprint(streams)==self.tables
        batch,tables,view=self._view
        return ((self.batch,self.tables)==(batch,tables) and len(view)==len(streams)==2
                and all(_identical(blob,parts) for blob,parts in zip(streams,view)))


def _identity(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _engine():
    return _load(PIN, _identity(os.stat(LIB, follow_symlinks=False)))


def prepare():
    """Optional once in the trusted owner. Cache verified code, no context or live state."""
    import generation
    _engine()


@lru_cache(maxsize=1)
def _load(pin, identity):
    fd = os.open(LIB, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        st = os.fstat(fd)
        if (_identity(st) != identity or not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_mode & 0o022
                or st.st_size > 8 * 1024 * 1024 or _hash(f.read()).hex() != pin):
            raise ValueError('unsupported library')
        lib = ct.CDLL('/proc/self/fd/' + str(fd))
    ptr, buf, ui, num = ct.c_void_p, ct.c_char_p, ct.c_uint, ct.c_int
    for name, result, args in (
        ('nft_ctx_new', ptr, [ui]), ('nft_ctx_free', None, [ptr]),
        ('nft_ctx_buffer_output', num, [ptr]), ('nft_ctx_buffer_error', num, [ptr]),
        ('nft_ctx_output_set_flags', None, [ptr, ui]),
        ('nft_ctx_get_output_buffer', buf, [ptr]), ('nft_ctx_get_error_buffer', buf, [ptr]),
        ('nft_run_cmd_from_buffer', num, [ptr, buf]),
    ):
        fn = getattr(lib, name)
        fn.restype, fn.argtypes = result, args
    return lib


def _run(lib, command):
    # Fresh context (and kernel dump) each time. No retained object cache.
    ctx = lib.nft_ctx_new(0)
    if not ctx:
        raise MemoryError
    try:
        if lib.nft_ctx_buffer_output(ctx) or lib.nft_ctx_buffer_error(ctx):
            raise RuntimeError('buffer setup')
        if command in _LIST:
            lib.nft_ctx_output_set_flags(ctx, _JSON)
        if lib.nft_run_cmd_from_buffer(ctx, command) or lib.nft_ctx_get_error_buffer(ctx):
            raise RuntimeError('nft failed')
        return lib.nft_ctx_get_output_buffer(ctx)
    finally:
        lib.nft_ctx_free(ctx)


def _now():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def _current():
    st = os.stat('/proc/self/ns/net')
    return st.st_dev, st.st_ino


def _worker(channel, parent, batch, old, new, ns, cutoff):
    if (ct.CDLL(None).prctl(1, signal.SIGKILL, 0, 0, 0) or os.getppid() != parent
            or _current() != ns):
        return 1
    # Disposable fork: skip inherited cyclic-heap scans while processing the
    # bounded, acyclic JSON. Refcounts stay active; os._exit releases the heap.
    # Never change collection policy in the parent or a persistent service.
    gc.disable()
    engine = _engine()
    import generation
    # Different families require separate libnftables contexts. One generation
    # must cover both dumps and the supervisor's authorization response.
    def snapshot(expected):
        before = generation.query()
        if not expected.matches(tuple(_run(engine,cmd) for cmd in _LIST)):
            raise RuntimeError('reference mismatch')
        if before != generation.query():
            raise RuntimeError('rules changed during observation')
        return before
    current = snapshot(old)
    channel.sendall(b'P')
    if channel.recv(2) != b'Y' or current != generation.query() or _now() >= cutoff:
        return 3
    t = time.perf_counter_ns()
    if _run(engine, batch):
        return 4
    dt = time.perf_counter_ns() - t
    after = snapshot(new)
    # Replacement of both tables is a single netfilter commit. Reject any
    # intervening publication, even outside the owned tables (also on wrap).
    if after != (*ns, current[2] + 1) or _now() >= cutoff:
        return 5
    channel.sendall(b'V' + struct.pack('!QI', dt, after[2]))
    return 0


def full_replace(batch, old, new, namespace, allowed, cutoff, *, timing=None):
    """Commit under an external exclusive lock. No local fallback on failure.

    namespace is the trusted (st_dev, st_ino) of the already-selected netns.
    allowed(old_digest, new_digest) checks the still-live approval, owner and
    trusted reference pair. It must be bounded and must not change namespace.
    cutoff is an absolute CLOCK_BOOTTIME deadline of at most three seconds.
    """
    try:
        if (type(batch) is not bytes or not 0 < len(batch) <= 1048576 or b'\x00' in batch
                or not batch.startswith(b'# AX6NET1 version ')
                or not batch.partition(b'\n')[2].startswith(_PREFIX) or batch[-1:] != b'\n'
                or type(cutoff) not in (int, float) or not 0 < cutoff - _now() <= 3
                or type(old) is not Reference or type(new) is not Reference
                or not all(type(x) is bytes and len(x) == 32
                           for x in (old.batch, old.tables, new.batch, new.tables))
                or old.batch == new.batch or _hash(batch) != new.batch
                or len(os.listdir('/proc/self/task')) != 1
                or signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL):
            return False

        def approved():
            return (allowed(old.batch, new.batch) is True and _current() == namespace
                    and _now() < cutoff)

        if not approved():
            return False
        own, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with own, child:
            parent = os.getpid()
            pid = os.fork()
            if not pid:
                try:
                    own.close()
                    status = _worker(child, parent, batch, old, new, namespace, cutoff)
                except BaseException:
                    status = 99
                os._exit(status)
            fd = None
            reaped = False
            try:
                child.close()
                fd = os.pidfd_open(pid)
                own.settimeout(max(0, cutoff - _now()))
                if own.recv(2) != b'P' or not approved():
                    return False
                own.settimeout(max(0, cutoff - _now()))
                own.sendall(b'Y')
                own.settimeout(max(0, cutoff - _now()))
                record = own.recv(14)
                if len(record) != 13 or record[0:1] != b'V':
                    return False
                poll = select.poll()
                poll.register(fd, select.POLLIN)
                if not poll.poll(max(0, math.ceil((cutoff - _now()) * 1000))):
                    return False
                _, code = os.waitpid(pid, 0)
                reaped = True
                if code != 0 or not approved():
                    return False
                # Approval can block or trigger an unrelated update. Verify
                # the exact child's generation *after* the owner's callback.
                import generation
                dt, stamp = struct.unpack('!QI', record[1:])
                if generation.query() != (*namespace, stamp) or _now() >= cutoff:
                    return False
                if timing is not None:
                    timing.append(dt)
                return True
            finally:
                if fd is not None:
                    os.close(fd)
                if not reaped:
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    os.waitpid(pid, 0)
    except Exception:
        return False
