#!/usr/bin/env python3
"""Patch the audited diagnostic script in a private package assembly tree."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile

BEFORE = '2d23deb1c500a4e53f87f6b8c552f177eac9d336b0a3f9d68e5c9bc9955211d4'
AFTER = 'fe29245f9cc37ea5073981fdb40efafa3dba2c271e19314b5c638f80e8699449'

HEADER = r'''# AX6 diagnostics: one read-only pass over installed package metadata.
# No package-manager command or package-manager lock is needed.
ax6_debug_packages() {
   local db=/usr/lib/opkg/status format=opkg rows key value
   if [ ! -f "$db" ]; then
      db=/lib/apk/db/installed
      format=apk
   fi
   [ -f "$db" ] && [ -r "$db" ] || return 1
   rows=$(LC_ALL=C awk -v fmt="$format" '
      function emit() {
         if (pkg ~ /^[A-Za-z0-9_+.-]+$/ && (fmt=="apk" || installed)) {
            if (ver ~ /^[A-Za-z0-9_+.:~-]+$/) print pkg, ver
            if (pkg=="libc" && arch ~ /^[A-Za-z0-9_+.-]+$/) print "@arch", arch
         }
         pkg=ver=arch=""; installed=0
      }
      { sub(/\r$/, "") }
      /^$/ { emit(); next }
      fmt=="opkg" {
         if (/^Package:[ \t]/) { emit(); pkg=$2 }
         else if (/^Version:[ \t]/) ver=$2
         else if (/^Architecture:[ \t]/) arch=$2
         else if (/^Status:[ \t]/) installed=(NF==4 && $4=="installed")
         next
      }
      /^P:/ { emit(); pkg=substr($0,3) }
      /^V:/ { ver=substr($0,3) }
      /^A:/ { arch=substr($0,3) }
      END { emit() }
   ' "$db" 2>/dev/null) || return 1
   while IFS=' ' read -r key value; do
      case "$key" in
         @arch) cpu_model=$value ;;
         '') ;;
         *) ax6_debug_versions["$key"]=$value ;;
      esac
   done <<<"$rows"
}

ipk_v() {
   printf '%s\n' "${ax6_debug_versions[$1]:-}"
}

# Keep one stable lock inode. Bash saves the descriptor close-on-exec
# for the group, so helpers never inherit this diagnostic lock.
ax6_debug_lock=/tmp/lock/openclash_debug.lock
[ ! -L "$ax6_debug_lock" ] && { [ ! -e "$ax6_debug_lock" ] || [ -f "$ax6_debug_lock" ]; } || exit 1
exec 885>>"$ax6_debug_lock" || exit 1
flock -x 885 || exit 1
{
declare -A ax6_debug_versions=()
cpu_model=
ax6_debug_packages || :

'''

def digest(data):
    return hashlib.sha256(data).hexdigest()


def transform(data):
    src = data.decode()
    prefix = src[:src.index('set_lock() {')]
    config = src[src.index('DEBUG_LOG='):src.index('if [ -x "/bin/opkg" ]; then', src.index('core_model='))]
    tail = src[src.index('core_meta_version='):src.rindex('\ndel_lock')]
    return (prefix + HEADER + config + tail + '\n} 885>&-\nexec 885>&-\n').encode()


def run(action, path):
    if action not in ('apply', 'check') or path.is_symlink() or not path.is_file() or path.stat().st_nlink != 1:
        raise ValueError('expected apply|check and a private diagnostic script')
    data = path.read_bytes()
    if digest(data) == AFTER:
        return
    if action != 'apply' or digest(data) != BEFORE:
        raise ValueError('unreviewed diagnostic script ' + digest(data))
    result = transform(data)
    if digest(result) != AFTER:
        raise ValueError('unexpected diagnostic script result')
    subprocess.run(['bash', '-n'], input=result, check=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(result)
            f.close()
            tmp.chmod(path.stat().st_mode & 0o777)
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


if __name__ == '__main__':
    if len(sys.argv) != 3:
        sys.exit('usage: apply|check PATH/openclash_debug.sh')
    try:
        run(sys.argv[1], Path(sys.argv[2]))
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(str(exc))
    print('AX6 diagnostics verified', AFTER)
