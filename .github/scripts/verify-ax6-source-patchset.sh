#!/bin/sh
# Works with both full checkouts and an offline bare Git repository.
set -eu
exec python3 -IB - "$@" <<'PY'
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def safe_path(name):
    require(name and not re.search(rb'[\s\\\x00-\x1f\x7f]', name), "invalid file name")
    require(not {b'', b'.', b'..', b'.git'}.intersection(name.lower().split(b'/')),
            "invalid file component")
    return name


def regular(path):
    require(stat.S_ISREG(path.lstat().st_mode), "not a regular file")
    return path.read_bytes()


def main(args):
    require(len(args) in (5, 6), "usage: <source> <manifest> <absent> <sha256> <base> [<target>]")
    src, manifest, absent, wanted, base = args[:5]
    source = Path(src).resolve(strict=True)
    require(re.fullmatch(r'[0-9a-f]{40}', base) and re.fullmatch(r'[0-9a-f]{64}', wanted),
            "invalid pinned source or digest")
    manifest_bytes, absent_bytes = regular(Path(manifest)), regular(Path(absent))
    require(sha(manifest_bytes) == wanted, "source patchset manifest hash mismatch")
    present, missing = {}, set()
    for row in manifest_bytes.splitlines(keepends=True):
        match = re.fullmatch(rb'([a-f0-9]{64})  (.+)\n', row)
        require(match, "invalid manifest row")
        name = safe_path(match[2])
        require(name not in present, "duplicate manifest row")
        present[name] = match[1].decode('ascii')
    for row in absent_bytes.splitlines(keepends=True):
        require(row.endswith(b'\n'), "invalid absent row")
        name = safe_path(row[:-1])
        require(name not in missing and name not in present, "duplicate or overlapping absent row")
        missing.add(name)

    # Pin both objects before computing any file digest. Git statuses are checked
    # directly, without a pipeline, rename heuristics or path quoting ambiguities.
    env = dict(PATH=os.environ["PATH"], LC_ALL="C", GIT_ALLOW_PROTOCOL="",
               GIT_NO_LAZY_FETCH="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    def git(*cmd, payload=b''):
        return subprocess.run(["git", "--no-optional-locks", "--no-replace-objects",
                               "-c", "core.fsmonitor=false", "-C", source, *cmd],
                              input=payload, capture_output=True, check=True, env=env).stdout

    bare = git("rev-parse", "--is-bare-repository").strip() == b"true"
    if not bare:
        require(Path(os.fsdecode(git("rev-parse", "--show-toplevel").strip())).resolve() == source,
                "source is not the checkout root")
    head = git("rev-parse", "--verify", "HEAD^{commit}").strip().decode("ascii")
    require(re.fullmatch(r'[0-9a-f]{40}', head), "invalid target commit")
    require(len(args) == 5 or args[5] == head, "source target does not match lock")
    require(git("cat-file", "-t", base) == b"commit\n", "invalid base object")
    def tree(commit):
        entries = {}
        for row in git("ls-tree", "-r", "-z", "--full-tree", commit).split(b'\0'):
            if not row:
                continue
            info, name = row.split(b'\t', 1)
            require(name not in entries, "duplicate Git path")
            entries[name] = info.split()
        return entries
    before, after = tree(base), tree(head)
    changed = {n for n in after if before.get(n) != after[n]}
    require(changed == set(present), "source patchset does not match complete Git diff")
    require(before.keys() - after.keys() == missing, "absent list disagrees with Git diff")
    require(present or missing, "empty source diff")
    names = sorted(present)
    for name in names:
        mode, kind, oid = after[name]
        require(mode in (b'100644', b'100755') and kind == b'blob', "unsupported Git entry")
    blobs = git("cat-file", "--batch", payload=b"".join(after[n][2] + b"\n" for n in names))
    offset = 0
    for name in names:
        stop = blobs.index(b"\n", offset)
        oid, kind, size = blobs[offset:stop].split()
        require(oid == after[name][2] and kind == b"blob", "unexpected blob")
        offset = stop + 1 + int(size)
        require(blobs[offset:offset+1] == b"\n", "truncated Git object")
        require(sha(blobs[stop+1:offset]) == present[name], "committed source digest mismatch")
        offset += 1
    require(offset == len(blobs), "unexpected Git output")
    if not bare:
        for name in names + sorted(missing):
            path = source
            for part in os.fsdecode(name).split("/"):
                path = path / part
                require(not path.is_symlink(), "symbolic link in source path")
            if name in missing:
                require(not os.path.lexists(path), "obsolete source path remains")
                continue
            require(sha(regular(path)) == present[name], "checked out source digest mismatch")
            require(bool(path.stat().st_mode & stat.S_IXUSR) == (after[name][0] == b"100755"),
                    "source execute bit differs")
        require(not git("status", "--porcelain=v1", "-z", "--untracked-files=all"),
                "source checkout not clean")
    require(git("rev-parse", "--verify", "HEAD^{commit}").strip().decode() == head,
            "source commit changed")
    print("AX6 source patchset provenance: PASS")
    print("commit=%s present=%d absent=%d bare=%d" % (head, len(names), len(missing), bare))


try:
    main(sys.argv[1:])
except (OSError, ValueError, subprocess.SubprocessError) as err:
    print("AX6 source patchset provenance: REJECT", type(err).__name__,
          str(err) if isinstance(err, ValueError) else "", file=sys.stderr)
    sys.exit(2)
PY
