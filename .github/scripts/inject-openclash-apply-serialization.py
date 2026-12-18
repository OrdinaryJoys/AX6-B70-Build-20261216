#!/usr/bin/env python3
"""AX6 B81 apply serialization for OpenClash init.

Fixes the A-01/E-01 window where fw4's 30s include timeout kills the include
while a long reload wait still holds procd_lock/fd9.

Design:
- A dedicated apply mutex (fd 8) serializes all firewall mutation sections.
- Long waits still happen in the existing background start / restore paths, but
  those paths must not hold procd_lock (fd 1000) or the reload lock (fd 9).
  - start_service: `( exec 1000>&-; check_core_status "start" ) &`
  - reload_service restore: `( exec 9>&- 1000>&-; check_core_status ) &`
- Only the short mutation sections acquire the apply lock:
  - TUN route/rule mutation block in check_core_status and the final
    change_dnsmasq/apply block;
  - reload_service firewall/manual/revert branches and stop_service revert.
- check_core_status does revert_firewall once inside the apply lock before
  rebuilding (TUN branch or final block, guarded by ax6_core_reverted), so a
  background apply cannot duplicate rules left by a concurrent reload.
- Never acquire the apply lock across a long wait.

This is a complete ordering fix only with the init edits below; do not apply
just `exec 1000>&-` without the apply mutex.

Usage:
  inject-openclash-apply-serialization.py apply <openclash-init>
  inject-openclash-apply-serialization.py check <openclash-init>
"""
import sys

BEGIN = "# AX6 apply serialization v1 begin"
END = "# AX6 apply serialization v1 end"

HELPER = '''# AX6 apply serialization v1 begin
# Serialize firewall mutation sections without holding this lock during
# long core/TUN waits. Callers release procd_lock (fd 1000) and reload lock
# (fd 9) before waiting; fw4 include can then finish within its 30s timeout.
ax6_apply_lock_acquire()
{
   [ "${ax6_apply_lock_held:-0}" = "1" ] && return 0
   if command -v flock >/dev/null 2>&1; then
      local ax6_apply_lock_file=${AX6_APPLY_LOCK_FILE:-/var/lock/ax6-openclash-apply.lock}
      local ax6_apply_lock_tries=${AX6_APPLY_LOCK_TRIES:-20}
      exec 8>>"$ax6_apply_lock_file" || return 1
      local ax6_apply_lock_try=0
      while ! flock -n 8; do
         ax6_apply_lock_try=$((ax6_apply_lock_try + 1))
         if [ "$ax6_apply_lock_try" -ge "$ax6_apply_lock_tries" ]; then
            LOG_WARN "AX6 apply lock timeout after ${ax6_apply_lock_tries}s"
            return 1
         fi
         sleep 1
      done
   fi
   ax6_apply_lock_held=1
   return 0
}
# AX6 apply serialization v1 end
'''

HEAD = 'check_core_status()\n{\n   TUN_WAIT=0\n'

TUN = '''      if [ -n "$(pidof clash)" ]; then
         while ( [ -n "$(pidof clash)" ] && [ -n "$(ip -6 rule show |grep 2022)" ] && [ "$CORE_WAIT" -le 10 ] )
'''
TUN_LOCKED = '''      ax6_apply_lock_acquire || return 1
      if [ -n "$(pidof clash)" ]; then
         revert_firewall
         ax6_core_reverted=1
         while ( [ -n "$(pidof clash)" ] && [ -n "$(ip -6 rule show |grep 2022)" ] && [ "$CORE_WAIT" -le 10 ] )
'''

FINAL = '   # redirect dns setting after core started, prevent core dns lookup failure\n'
FINAL_LOCKED = '''   ax6_apply_lock_acquire || return 1
   [ "${ax6_core_reverted:-0}" = "1" ] || revert_firewall
   # redirect dns setting after core started, prevent core dns lookup failure
'''

FW = '''      LOG_OUT "【${CUR_RELOAD_NUM}/$MAX_RELOAD】Reload OpenClash Firewall Rules..."
      revert_firewall
'''
FW_LOCKED = '''      LOG_OUT "【${CUR_RELOAD_NUM}/$MAX_RELOAD】Reload OpenClash Firewall Rules..."
      ax6_apply_lock_acquire || return $?
      revert_firewall
'''

MAN = '''      LOG_OUT "Manually Reload Firewall Rules..."
      revert_firewall
'''
MAN_LOCKED = '''      LOG_OUT "Manually Reload Firewall Rules..."
      ax6_apply_lock_acquire || return $?
      revert_firewall
'''

REV = '''   if pidof clash >/dev/null && [ "$enable" == "1" ] && [ "$1" == "revert" ]; then
      revert_firewall
      revert_dnsmasq
'''
REV_LOCKED = '''   if pidof clash >/dev/null && [ "$enable" == "1" ] && [ "$1" == "revert" ]; then
      ax6_apply_lock_acquire || return $?
      revert_firewall
      revert_dnsmasq
'''

STOP = '''      LOG_OUT "Step 2: Delete OpenClash Firewall Rules..."
      revert_firewall
'''
STOP_LOCKED = '''      LOG_OUT "Step 2: Delete OpenClash Firewall Rules..."
      ax6_apply_lock_acquire || return $?
      revert_firewall
'''

START = '      check_core_status "start" &\n'
START_NEW = '      ( exec 1000>&-; check_core_status "start" ) &\n'

RESTORE = '''   if pidof clash >/dev/null && [ "$enable" == "1" ] && [ "$1" == "restore" ]; then
      do_run_mode
      # used for config subscribe, not background for avoiding system unready
      check_core_status
   fi
'''
RESTORE_NEW = '''   if pidof clash >/dev/null && [ "$enable" == "1" ] && [ "$1" == "restore" ]; then
      do_run_mode
      # AX6 apply serialization v1: restore may wait for core/TUN for minutes.
      # Release procd_lock (fd 1000) and reload lock (fd 9) before the long
      # wait; mutation sections take the shared apply mutex.
      ( exec 9>&- 1000>&-; check_core_status ) &
   fi
'''


def die(msg):
    sys.stderr.write(msg + "\n")
    raise SystemExit(2)


def check(text):
    if text.count(HELPER) != 1:
        die("inject-apply-lock: helper body missing/drifted")
    if text.count("   TUN_WAIT=0\n   ax6_core_reverted=0\n") != 1:
        die("inject-apply-lock: check_core_status reverted flag missing")
    if text.count(BEGIN) != 1 or text.count(END) != 1:
        die("inject-apply-lock: helper markers missing/duplicated")
    if text.count(TUN_LOCKED) != 1:
        die("inject-apply-lock: TUN mutation lock call missing/duplicated")
    if text.count(FINAL_LOCKED) != 1:
        die("inject-apply-lock: final apply lock call missing/duplicated")
    if text.count(FW_LOCKED) != 1:
        die("inject-apply-lock: firewall branch lock call missing/duplicated")
    if text.count(MAN_LOCKED) != 1:
        die("inject-apply-lock: manual branch lock call missing/duplicated")
    if text.count(REV_LOCKED) != 1:
        die("inject-apply-lock: revert branch lock call missing/duplicated")
    if text.count(STOP_LOCKED) != 1:
        die("inject-apply-lock: stop_service lock call missing/duplicated")
    if text.count(START_NEW) != 1:
        die("inject-apply-lock: background start reload release missing/duplicated")
    if text.count(RESTORE_NEW) != 1:
        die("inject-apply-lock: detached restore branch missing/duplicated")
    for old in (FW, MAN, REV, STOP, START, RESTORE):
        if text.count(old):
            die("inject-apply-lock: unpatched anchor still present")
    return 0


def apply(text):
    if BEGIN in text:
        check(text)
        return text
    for old in (HEAD, TUN, FINAL, FW, MAN, REV, STOP, START, RESTORE):
        if text.count(old) != 1:
            die("inject-apply-lock: anchor missing/ambiguous (%r)" % old.splitlines()[0])
    out = text.replace(HEAD, HELPER + HEAD.replace('   TUN_WAIT=0\n', '   TUN_WAIT=0\n   ax6_core_reverted=0\n'), 1)
    out = out.replace(TUN, TUN_LOCKED, 1)
    out = out.replace(FINAL, FINAL_LOCKED, 1)
    out = out.replace(FW, FW_LOCKED, 1)
    out = out.replace(MAN, MAN_LOCKED, 1)
    out = out.replace(REV, REV_LOCKED, 1)
    out = out.replace(STOP, STOP_LOCKED, 1)
    out = out.replace(START, START_NEW, 1)
    out = out.replace(RESTORE, RESTORE_NEW, 1)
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
            print("inject-apply-lock: check PASS")
            return 0
        out = apply(text)
    except SystemExit:
        return 2
    try:
        with open(target + ".tmp", "w", encoding="utf-8") as f:
            f.write(out)
        os.replace(target + ".tmp", target)
    except OSError as exc:
        sys.stderr.write("cannot write %s: %s\n" % (target, exc))
        return 2
    print("inject-apply-lock: applied")
    return 0


if __name__ == "__main__":
    import os
    sys.exit(main())
