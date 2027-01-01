# SPDX-License-Identifier: GPL-2.0-only
"""Offline coordinator. No network, shell, private keys, or automatic activation.

Provisioning, signature verification and the transactional applicator are trusted
callbacks. The approval payload is public and fixed length except for the site.
A fresh independent checkpoint and a protected state directory are mandatory.
"""
from dataclasses import dataclass
import fcntl
import hashlib
import os
from pathlib import Path
import re
import stat
import tempfile


class Hold(Exception):
    """No acknowledgement. Never infer the state of the dataplane from this."""


def require(value, reason):
    if not value:
        raise Hold(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class Coverage:
    # Evidence obtained out of band. No values come from a client or a plan.
    bridge_ports: frozenset
    endpoint_bindings: frozenset
    forwarding: str
    proxy: str
    remote: str
    resolver: str
    rescue_verified: bool
    retired: bool = False


def checked(doc, compile_checked):
    require(type(doc) is bytes and 0 < len(doc) <= 24576, 'size')
    batch = compile_checked(doc)  # Strict AX6NET1 parser from the pinned package
    require(type(batch) is bytes and batch.startswith(b'# AX6NET1 version '), 'compiler')
    head, *rows = doc.decode('ascii').splitlines()
    _, ver, dns, mode, *uplink = head.split()
    # A change of private transport or multi-egress endpoints is a new physical
    # coverage decision. Incremental role transitions cannot alter them.
    uplink.extend(row for row in rows if row.startswith(('Z ', 'E ')))
    ports = frozenset(row.split()[1] for row in rows if row.startswith('B '))
    devices = {}
    for row in rows:
        if row.startswith('D '):
            _, name, role, status, *binding = row.split()
            devices[name] = role, status, tuple(binding)
    return int(ver), dns, mode, uplink, ports, devices, batch


def compare(a, b, observed):
    av, adns, amode, awan, ap, old, _ = a
    bv, bdns, bmode, bwan, bp, new, _ = b
    require(bv == av + 1, 'generation')
    require(awan == bwan and ap == bp and old.keys() == new.keys(), 'inventory')
    require(type(observed) is Coverage and observed.rescue_verified is True, 'recovery')
    require(observed.forwarding == 'lab-software-only', 'unproven hardware path')
    require(bp == observed.bridge_ports, 'bridge coverage')
    require(observed.remote == 'lab-single-service', 'overlay coverage')
    require(observed.resolver == 'lab-dedicated', 'resolver')
    require(observed.proxy == ('lab-dedicated' if bmode == 'proxy' else
                                'lab-redirect' if bmode == 'redirect' else 'absent'), 'proxy')
    require(frozenset((k, *v[2]) for k, v in new.items()) == observed.endpoint_bindings, 'binding')
    grant = (adns == 'hold' and bdns == 'up') or (amode != bmode and bmode != 'hold')
    for name, (role, status, binding) in new.items():
        was, last, prior = old[name]
        require(binding == prior, 'substitution')
        if 'admin' in (was, role):
            require(old[name] == new[name], 'admin')
        if role != was:
            require(was == 'pending' and role == 'guest' and status == 'active', 'role')
        if last == 'revoked' and status == 'active':
            grant = True
    if grant:
        require(observed.retired is True, 'old sessions')
    return grant


def envelope(site, before, after, batch):
    require(type(site) is str and re.fullmatch('[a-z][a-z0-9-]{0,31}', site), 'site')
    return ('AX6-GUARD-NET-1\n' + site + '\n' + digest(before) + '\n' +
            digest(after) + '\n' + digest(batch) + '\n').encode('ascii')


def sync_write(folder, data):
    # Trusted, owned, private directory. Separate lock survives atomic rename.
    with tempfile.NamedTemporaryFile(dir=folder, delete=False) as f:
        try:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            os.replace(f.name, folder / 'receipt')
            fd = os.open(folder, os.O_DIRECTORY | os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            Path(f.name).unlink(missing_ok=True)


class Coordinator:
    def __init__(self, folder, site, compile_checked, verify, apply_readback):
        self.folder = Path(folder)
        self.site = site
        self.compile = compile_checked
        self.verify = verify
        self.apply_readback = apply_readback

    def advance(self, anchor, before, after, observed, signatures):
        """Called by a trusted broker. A pending receipt only permits exact retry."""
        folder = self.folder
        st = folder.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid()
                and (st.st_mode & 0o077) == 0, 'unsafe directory')
        fd = os.open(folder / 'lock', os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR | os.O_NONBLOCK, 0o600)
        try:
            inode = os.fstat(fd)
            require(stat.S_ISREG(inode.st_mode) and inode.st_uid == os.geteuid()
                    and inode.st_nlink == 1 and (inode.st_mode & 0o077) == 0, 'unsafe lock')
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as e:
                raise Hold('busy') from e
            a = checked(before, self.compile)
            b = checked(after, self.compile)
            require(digest(before) == anchor, 'checkpoint')
            two = compare(a, b, observed)
            payload = envelope(self.site, before, after, b[-1])
            for role in (('policy', 'witness') if two else ('policy',)):
                sig = signatures.get(role)
                require(type(sig) is bytes and 0 < len(sig) <= 512 and
                        self.verify(role, payload, sig) is True, 'signature')
            pending = ('pending ' + digest(payload) + '\n').encode()
            path = folder / 'receipt'
            st = path.lstat()
            require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.geteuid()
                    and st.st_size <= 96 and (st.st_mode & 0o077) == 0, 'receipt')
            require(path.read_bytes() in (pending, ('head ' + anchor + '\n').encode()), 'conflict')
            sync_write(folder, pending)
            require(self.apply_readback(b[-1]) is True, 'unconfirmed')
            head = digest(after)
            sync_write(folder, ('head ' + head + '\n').encode())
            return head
        finally:
            os.close(fd)
