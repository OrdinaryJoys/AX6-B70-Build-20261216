#!/usr/bin/env python3
"""AX6 B76 startup/reload hardening for OpenClash init.

1) check_core_status: create IPv6 TUN policy only when ipv6_enable=1, matching
   the helper/fw-check semantics (upstream only looked at ipv6_mode 2|3).
2) reload_service: serialize all reload paths through a process-held flock so
   watchdog / fw4 include / fw-health manual reloads cannot interleave.

Usage:
  inject-openclash-startup-reload-guards.py apply <openclash-init>
  inject-openclash-startup-reload-guards.py check <openclash-init>
"""
import os
import sys
import tempfile

GUARD_MARKER = "# AX6 IPv6 TUN startup guard v1"
LOCK_MARKER = "# AX6 reload serialization v1"
OLD_OUTER = '''   if [ -n "$en_mode_tun" ] || [ "$ipv6_mode" -eq 2 ] || [ "$ipv6_mode" -eq 3 ]; then
      check_mod "tun"
'''
NEW_OUTER = '''   # AX6 IPv6 TUN startup guard v1: match helper/fw-check ipv6_enable semantics.
   if [ -n "$en_mode_tun" ] || { [ "$ipv6_enable" = "1" ] && { [ "$ipv6_mode" -eq 2 ] || [ "$ipv6_mode" -eq 3 ]; }; }; then
      check_mod "tun"
'''
OLD_INNER = '''         if [ "$ipv6_mode" -eq 2 ] || [ "$ipv6_mode" -eq 3 ]; then
            ip -6 route add default dev utun table "$PROXY_ROUTE_TABLE"
'''
NEW_INNER = '''         if [ "$ipv6_enable" = "1" ] && { [ "$ipv6_mode" -eq 2 ] || [ "$ipv6_mode" -eq 3 ]; }; then
            ip -6 route add default dev utun table "$PROXY_ROUTE_TABLE"
'''
RELOAD_HEAD = '''reload_service()
{
   get_config
'''
LOCK_BLOCK = '''   # AX6 reload serialization v1: serialize watchdog / fw4 include / manual
   # reloads; fd 9 is process-held and released when this init process exits.
   if command -v flock >/dev/null 2>&1; then
      exec 9>>/tmp/ax6-openclash-reload.lock
      ax6_reload_lock_try=0
      while ! flock -n 9; do
         ax6_reload_lock_try=$((ax6_reload_lock_try + 1))
         if [ "$ax6_reload_lock_try" -ge 120 ]; then
            LOG_OUT "AX6 reload lock timeout after 120s"
            return 1
         fi
         sleep 1
      done
   fi
'''


NEW_RELOAD_HEAD = RELOAD_HEAD + LOCK_BLOCK


def die(msg):
    sys.stderr.write(msg + "\n")
    raise SystemExit(2)


def check(text):
    if text.count(GUARD_MARKER) != 1:
        die("inject-startup-guards: IPv6 guard marker missing/duplicated")
    if text.count(NEW_OUTER) != 1:
        die("inject-startup-guards: guarded outer TUN condition missing/duplicated")
    if text.count(NEW_INNER) != 1:
        die("inject-startup-guards: guarded inner IPv6 policy condition missing/duplicated")
    if text.count(OLD_OUTER) or text.count(OLD_INNER):
        die("inject-startup-guards: unguarded check_core_status condition still present")
    if text.count(LOCK_MARKER) != 1 or text.count(LOCK_BLOCK) != 1:
        die("inject-startup-guards: reload serialization block missing/duplicated")
    if text.count(NEW_RELOAD_HEAD) != 1:
        die("inject-startup-guards: locked reload_service header missing/duplicated")
    return 0


def apply(text):
    if GUARD_MARKER in text or LOCK_MARKER in text:
        check(text)
        return text
    if text.count(OLD_OUTER) != 1 or text.count(OLD_INNER) != 1:
        die("inject-startup-guards: IPv6 TUN condition anchors missing/ambiguous")
    if text.count(RELOAD_HEAD) != 1:
        die("inject-startup-guards: reload_service header anchor missing/ambiguous")
    out = text.replace(OLD_OUTER, NEW_OUTER, 1).replace(OLD_INNER, NEW_INNER, 1)
    out = out.replace(RELOAD_HEAD, RELOAD_HEAD + LOCK_BLOCK, 1)
    check(out)
    return out


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("apply", "check"):
        sys.stderr.write("usage: %s <apply|check> <openclash-init>\n" % sys.argv[0])
        return 64
    mode, target = sys.argv[1], sys.argv[2]
    try:
        with open(target, "r", encoding="utf-8") as f:
            text = f.read()
    except OSError as exc:
        sys.stderr.write("cannot read %s: %s\n" % (target, exc))
        return 2
    try:
        if mode == "check":
            check(text)
            print("inject-startup-guards: check PASS")
            return 0
        out = apply(text)
    except SystemExit:
        return 2
    if out == text:
        print("inject-startup-guards: already applied")
        return 0
    directory = os.path.dirname(os.path.abspath(target))
    fd, tmp = tempfile.mkstemp(prefix=".openclash-guards.", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(out)
        os.chmod(tmp, os.stat(target).st_mode & 0o7777)
        os.replace(tmp, target)
        tmp = None
    finally:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    print("inject-startup-guards: applied")
    return 0


if __name__ == "__main__":
    sys.exit(main())
