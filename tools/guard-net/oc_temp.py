# SPDX-License-Identifier: GPL-2.0-only
"""Boot-local workspaces only. Never enumerate /tmp or match by age or PID.

Before a job writes a credential, it links one empty file into a root-only
index. The creator and its helpers hold an exclusive lock on that inode.
Reclamation needs both inode identities and an exclusive lock. The persistent
publication journal is independent and has its own recovery rules.
"""

from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import re
import stat
import tempfile

_BASE = Path("/tmp")
_TAG = ".ax6-owner"
_VALID = re.compile(
    r"(?:ax6-oc-ui[.][a-zA-Z0-9]{8}|ax6-openclash-sub[.][a-zA-Z0-9]{6}|ax6-render[.][a-zA-Z0-9]{8}|ax6_(?:edit|uci)_[a-z0-9_]{8})"
)


def _check(value):
    if not value:
        raise ValueError("temporary ownership conflict")


def _tag(info):
    _check(
        stat.S_ISREG(info.st_mode)
        and stat.S_IMODE(info.st_mode) == 0o600
        and info.st_uid == info.st_size == 0
        and info.st_nlink in (1, 2)
    )


def _directory(path):
    info = path.lstat()
    _check(
        stat.S_ISDIR(info.st_mode)
        and stat.S_IMODE(info.st_mode) == 0o700
        and not info.st_uid
        and path.resolve() == path
    )
    return info


def _children(folder, changes=False):
    """Only these private transaction files. Preflight everything before removal."""
    found = []
    for child in folder.iterdir():
        _check(len(found) < 256)
        if not changes and child.name == _TAG:
            continue
        if (
            not changes
            and child.name == "changes"
            and folder.name.startswith(("ax6_edit_", "ax6_uci_"))
        ):
            info = _directory(child)
            found.extend(_children(child, True))
        else:
            info = child.lstat()
            _check(
                stat.S_ISREG(info.st_mode)
                and not info.st_uid
                and not info.st_mode & 0o022
                and info.st_nlink == 1
            )
        found.append((child, info))
    return found


def _purge(folder, identity, info):
    # Marker last. Termination during deletion must keep a recoverable claim
    # until all data files are gone.
    marker = folder / _TAG
    children = _children(folder)
    _check(
        os.path.samestat(identity, _directory(folder))
        and os.path.samestat(info, marker.lstat())
    )
    for child, seen in children:
        _check(os.path.samestat(seen, child.lstat()))
        if stat.S_ISDIR(seen.st_mode):
            child.rmdir()
        else:
            child.unlink()
    marker.unlink()
    folder.rmdir()


def _stamp(folder, root):
    return f"{folder.name}@{root.st_dev}.{root.st_ino}"


def _reap(card):
    name, _, key = card.name.partition("@")
    _check(_VALID.fullmatch(name) and re.fullmatch(r"[0-9]{1,20}[.][0-9]{1,20}", key))
    st = card.lstat()
    _tag(st)
    folder = _BASE / name
    with os.fdopen(
        os.open(card, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK), "r+b"
    ) as f:
        try:
            if name.startswith("ax6-oc-ui."):
                # The CGI parent uses POSIX lockf via nixio. Its helper holds
                # a separate flock while it consumes the request.
                fcntl.lockf(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        info = os.fstat(f.fileno())
        _tag(info)
        _check(os.path.samestat(st, info) and os.path.samestat(info, card.lstat()))
        if info.st_nlink == 2:
            identity = _directory(folder)
            _check(card.name == _stamp(folder, identity))
            marker = folder / _TAG
            _check(os.path.samestat(info, marker.lstat()))
            _purge(folder, identity, info)
        # With only one link the caller already removed its own marker.
        # Do not even inspect a directory that might have reused its name.
        _check(
            os.fstat(f.fileno()).st_nlink == 1 and os.path.samestat(info, card.lstat())
        )
        card.unlink()


def _slot(path):
    try:
        before = path.lstat()
    except FileNotFoundError:
        return
    _check(stat.S_ISREG(before.st_mode) and before.st_uid == 0 and before.st_nlink == 1)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        st = os.fstat(fd)
        _check(
            os.path.samestat(st, before)
            and st.st_uid == 0
            and st.st_gid in (0, 51951)
            and (
                stat.S_IMODE(st.st_mode) == 0o600
                or (st.st_gid == 51951 and stat.S_IMODE(st.st_mode) == 0o640)
            )
        )
        try:
            now = path.lstat()
        except FileNotFoundError:
            return
        _check(os.path.samestat(st, now) and now.st_nlink == 1)
        path.unlink()
    finally:
        os.close(fd)


def slots():
    # The application owns /runtime and /check. Never traverse those trees.
    # config.yaml is the last published runtime and cannot be swept.
    directory = _BASE / "ax6-openclash"
    try:
        st = directory.lstat()
    except FileNotFoundError:
        return
    _check(
        stat.S_ISDIR(st.st_mode)
        and stat.S_IMODE(st.st_mode) == 0o750
        and st.st_uid == 0
        and st.st_gid == 51951
        and directory.resolve() == directory
    )
    _slot(directory / "config.yaml.incoming")
    import oc_ui

    try:
        with oc_ui.exclusive(oc_ui.CHECK):
            _slot(directory / "check.yaml.incoming")
            _slot(directory / "check.yaml")
    except BlockingIOError:
        # The validator holding the lock is solely responsible for its slot.
        return


def sweep(r, folder=None, fd=None):
    with r.lock("oc-scratch-lock"):
        slots()
        directory = r.RUN / "oc-scratch"
        directory.mkdir(mode=0o700, exist_ok=True)
        _directory(directory)
        count = 0
        for card in directory.iterdir():
            count += 1
            _check(count <= 128)
            _reap(card)
        if folder is None:
            return
        _check(folder.parent == _BASE and _VALID.fullmatch(folder.name))
        identity = _directory(folder)
        marker = folder / _TAG
        info = os.fstat(fd)
        _tag(info)
        _check(os.path.samestat(info, marker.lstat()))
        # An inherited open file description keeps the lease in the parent
        # after the child has returned. No secret is written to the descriptor.
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        card = directory / _stamp(folder, identity)
        if info.st_nlink == 1:
            _check(count < 128)
            os.link(marker, card, follow_symlinks=False)
        _check(
            os.fstat(fd).st_nlink == 2
            and os.path.samestat(info, card.lstat())
            and os.path.samestat(identity, _directory(folder))
            and os.path.samestat(info, marker.lstat())
        )


@contextmanager
def workspace(r, prefix):
    _check(prefix in ("ax6_edit_", "ax6_uci_"))
    folder = Path(tempfile.mkdtemp(dir="/tmp", prefix=prefix))
    identity = _directory(folder)
    fd = None
    try:
        fd = os.open(
            folder / _TAG,
            os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_WRONLY | os.O_NOFOLLOW,
            0o600,
        )
        # The OpenClash shell uses 5-9, 889 and 1000. Keep our own lease
        # clear of that redirection set, including after an orphaned exec.
        if fd <= 9 or fd in (889, 1000):
            newfd = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 32)
            os.close(fd)
            fd = newfd
        _check(fd not in (889, 1000))
        sweep(r, folder, fd)
        yield str(folder), fd
    finally:
        if fd is None:
            folder.rmdir()
        else:
            try:
                _purge(folder, identity, os.fstat(fd))
            finally:
                os.close(fd)


def _ui(folder):
    _check(
        folder.parent == _BASE
        and folder.name.startswith("ax6-oc-ui.")
        and _VALID.fullmatch(folder.name)
    )
    return _directory(folder)


def claim_ui(r, folder):
    _ui(folder)
    marker = folder / _TAG
    with os.fdopen(
        os.open(marker, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK), "r+b"
    ) as f:
        info = os.fstat(f.fileno())
        _tag(info)
        _check(info.st_nlink == 1 and list(folder.iterdir()) == [marker])
        try:
            fcntl.lockf(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            sweep(r, folder, f.fileno())
            return
        raise ValueError("missing caller lock")


@contextmanager
def consumer(r, folder):
    identity = _ui(folder)
    marker = folder / _TAG
    try:
        info = marker.lstat()
    except FileNotFoundError:
        # Root-only non-CGI clients may supply their own one-shot input.
        # These directories cannot be collected by the registered sweeper.
        yield None
        return
    _tag(info)
    with os.fdopen(
        os.open(marker, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as f:
        fcntl.flock(f.fileno(), fcntl.LOCK_SH | fcntl.LOCK_NB)
        card = r.RUN / "oc-scratch" / _stamp(folder, identity)
        _check(
            info.st_nlink == 2
            and os.path.samestat(info, os.fstat(f.fileno()))
            and os.path.samestat(info, card.lstat())
            and os.path.samestat(identity, _directory(folder))
        )
        yield f.fileno()
