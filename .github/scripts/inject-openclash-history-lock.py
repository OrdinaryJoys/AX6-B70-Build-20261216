#!/usr/bin/env python3
"""Keep OpenClash history updates serialized without touching package locks."""
import argparse
import os
from pathlib import Path
import stat
import subprocess
import tempfile

LOCK = '''set_lock() {
   exec 881>"/tmp/lock/openclash_history_get.lock" 2>/dev/null
   flock -x 881 2>/dev/null
}

del_lock() {
   flock -u 881 2>/dev/null
   rm -rf "/tmp/lock/openclash_history_get.lock" 2>/dev/null
}
'''
OLD_RUN = '''set_lock

if [ "$1" = "close_all_conection" ]; then
   close_all_conection
   del_lock
   exit 0
fi
'''
OLD_ARCH = '''   if [ "$small_flash_memory" == "1" ] || [ -n "$(echo $core_version |grep mips)" ] || [ -n "$(echo $DISTRIB_ARCH |grep mips)" ] || [ -n "$(rm -f /var/lock/opkg.lock && opkg status libc 2>/dev/null |grep 'Architecture' |awk -F ': ' '{print $2}' |grep mips)" ] || [ -n "$(rm -f /lib/apk/db/lock && apk list libc 2>/dev/null |grep mips)" ]; then
'''
HELPERS = '''# AX6 history lock v1. The watchdog and stop may run concurrently.
ax6_history_fail() {
   logger -t openclash-history -p user.warn "$1" 2>/dev/null || :
   printf '%s\\n' "openclash-history: $1" >&2
   exit 1
}

ax6_history_copy() {
   [ -f "$1" ] || return 0
   [ ! -d "$2" ] || ax6_history_fail "invalid backup destination"
   if [ -f "$2" ]; then
      cmp -s "$1" "$2"
      case $? in
         0) return 0 ;;
         1) ;;
         *) ax6_history_fail "backup comparison failed" ;;
      esac
   fi
   ax6_history_tmp=$(mktemp "$2.tmp.XXXXXX") || ax6_history_fail "cannot stage backup"
   if ! cp "$1" "$ax6_history_tmp" || ! mv -f "$ax6_history_tmp" "$2"; then
      rm -f "$ax6_history_tmp"
      ax6_history_fail "backup publication failed"
   fi
}
'''
RUN = '''ax6_history_run() {
   # Keep the inode. Closing fd 6 releases the lock on every exit path.
   command -v flock >/dev/null 2>&1 || ax6_history_fail "missing flock"
   flock -n 6 || ax6_history_fail "history lock unavailable"
   if [ "${1:-}" = "close_all_conection" ]; then
      close_all_conection || ax6_history_fail "connection close failed"
      return 0
   fi
'''
ARCH = '''   # Use the firmware architecture. Never probe or unlock a package database.
   case "$small_flash_memory:$core_version:$DISTRIB_ARCH" in
      1:*|*mips*)
'''
CLOSE = '''
   return 0
}

ax6_history_run "$@" 6>>"/tmp/lock/openclash_history_get.lock" || ax6_history_fail "cannot open history lock"
'''
OLD_COPY = '''      if [ -f "$CACHE_PATH" ]; then
         cmp -s "$CACHE_PATH" "$HISTORY_PATH"
         if [ "$?" -ne "0" ]; then
            cp "$CACHE_PATH" "$HISTORY_PATH" 2>/dev/null
         fi
      fi
   fi
   if [ -f "$CACHE_PATH_OLD" ]; then
      cmp -s "$CACHE_PATH_OLD" "$HISTORY_PATH_OLD"
      if [ "$?" -ne "0" ]; then
         cp "$CACHE_PATH_OLD" "$HISTORY_PATH_OLD" 2>/dev/null
      fi
   fi
fi

del_lock'''
COPY = '''      ax6_history_copy "$CACHE_PATH" "$HISTORY_PATH"
      ;;
   esac
   ax6_history_copy "$CACHE_PATH_OLD" "$HISTORY_PATH_OLD"
fi
''' + CLOSE
EDITS = (
    (LOCK, HELPERS), (OLD_RUN, RUN),
    ('source "/etc/openwrt_release"', '. "/etc/openwrt_release"'),
    (OLD_ARCH, ARCH), (OLD_COPY, COPY),
)


def transform(text, verify):
    if not verify and HELPERS not in text:
        for old, new in EDITS:
            if text.count(old) != 1 or new in text:
                raise ValueError("missing or ambiguous upstream history anchor")
            text = text.replace(old, new, 1)
    if (any(text.count(new) != 1 or old in text for old, new in EDITS)
            or text.count('openclash_history_get.lock') != 1
            or any(bad in text for bad in ('opkg', '/lib/apk/', 'apk ', 'del_lock', 'set_lock'))
            or not text.rstrip().endswith(CLOSE.rstrip())):
        raise ValueError("history lock contract drift")
    return text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["apply", "check"])
    parser.add_argument("target", type=Path)
    args = parser.parse_args()
    target = args.target
    if target.is_symlink() or not target.is_file():
        parser.error("expected a regular history script")
    try:
        previous = target.read_text()
        result = transform(previous, args.mode == "check")
        subprocess.run(["sh", "-n"], input=result, text=True, check=True)
        if result != previous:
            with tempfile.NamedTemporaryFile("w", dir=target.parent, delete=False) as f:
                tmp = Path(f.name)
                try:
                    f.write(result)
                    f.close()
                    tmp.chmod(stat.S_IMODE(target.stat().st_mode))
                    os.replace(tmp, target)
                finally:
                    tmp.unlink(missing_ok=True)
    except (OSError, ValueError, subprocess.CalledProcessError) as err:
        parser.error(str(err))


if __name__ == "__main__":
    main()
