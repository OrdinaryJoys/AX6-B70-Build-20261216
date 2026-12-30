# SPDX-License-Identifier: GPL-2.0-only
"""Pin one complete dashboard in both the plugin and the rootfs overlay.

The OpenClash archive and the dashboard are verified separately by diy.sh.
Copying the latter over the former leaves files absent from the pinned tree.
Replace the plugin copy before opkg indexes it. Only disposable build trees
with both expected inputs are accepted.
"""

from pathlib import Path
import hashlib
import json
import shutil
import stat
import sys
import tempfile

SUBDIR = "usr/share/openclash/ui/metacubexd"
# OpenClash e553e82e01c697aefbe1555261a503f425e00ccd
PLUGIN = 55, "e22ed64464a21d71ea35f65e26eb2358cb675f77daf89992cf85c1c3ce288e4e"
# metacubexd 12412b3534fb9c17ab6bff2c541f0b06fe2b2af3
DASHBOARD = 171, "de4a72f8c4f258de56f88f1e371837533778884237d82c9c167f72d1cc9cf0ff"


def need(ok):
    if not ok:
        raise ValueError("dashboard identity or ownership mismatch")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def validate(files, dirs, pin):
    want = {str(p) for name in files for p in Path(name).parents if str(p) != "."}
    need(dirs == want)
    body = json.dumps(files, sort_keys=True, separators=(",", ":")).encode()
    need((len(files), digest(body)) == pin)


def scan(base, pin):
    need(base.absolute() == base.resolve() and base.is_dir())
    files, dirs = {}, set()
    for path in base.rglob("*"):
        meta = path.lstat()
        name = path.relative_to(base).as_posix()
        if stat.S_ISDIR(meta.st_mode):
            dirs.add(name)
        else:
            need(
                stat.S_ISREG(meta.st_mode)
                and meta.st_nlink == 1
                and meta.st_size <= 3000000
            )
            files[name] = digest(path.read_bytes())
    validate(files, dirs, pin)
    return files


def replace(build):
    target = build / "package/luci-app-openclash/root" / SUBDIR
    overlay = build / "files" / SUBDIR
    new = scan(overlay, DASHBOARD)
    old = scan(target, PLUGIN)
    need(len(old.keys() - new.keys()) == 44)
    # Same filesystem, before any Makefile or package manifest generation.
    with tempfile.TemporaryDirectory(dir=target.parent, prefix=".dashboard-") as tmp:
        work = Path(tmp)
        staged = work / "staged"
        shutil.copytree(overlay, staged, symlinks=True)
        scan(staged, DASHBOARD)
        prior = work / "prior"
        scan(target, PLUGIN)
        target.rename(prior)
        try:
            staged.rename(target)
        except BaseException:
            prior.rename(target)
            raise
        scan(target, DASHBOARD)
    print(
        "AX6 dashboard verified",
        len(old),
        len(new),
        "removed",
        len(old.keys() - new.keys()),
    )


def check_image(fs):
    prefix = SUBDIR + "/"
    fs.entry(SUBDIR, "drwxr-xr-x")
    files, dirs = {}, set()
    for path, entry in fs.rows.items():
        if not path.startswith(prefix):
            continue
        name = path[len(prefix) :]
        if entry[:1] == ["drwxr-xr-x"]:
            fs.entry(path, "drwxr-xr-x")
            dirs.add(name)
        else:
            size = fs.entry(path, "-rw-r--r--")
            need(0 <= size <= 3000000)
            data = fs.read("-cat", path)
            need(len(data) == size)
            files[name] = digest(data)
    validate(files, dirs, DASHBOARD)
    lines = fs.file("usr/lib/opkg/info/luci-app-openclash.list").decode().splitlines()
    paths = [path[1:] for path in lines if path.startswith("/" + prefix)]
    owned = [path for path in paths if path[len(prefix) :] not in dirs]
    need(sorted(owned) == sorted(prefix + k for k in files))
    print("AX6 dashboard image", len(files), "opkg", len(owned))


if __name__ == "__main__":
    need(sys.argv[1:] == ["stage"])
    replace(Path.cwd())
