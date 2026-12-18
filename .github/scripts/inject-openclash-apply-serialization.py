#!/usr/bin/env python3
"""AX6 B81 apply serialization for OpenClash init.

Fixes the A-01/E-01 window where fw4's 30s include timeout kills the include
while a long reload wait still holds procd_lock/fd9.

Design:
- A dedicated apply mutex (fd 8, default 12s try budget) serializes all firewall
  mutation sections.
- RT-08: the apply mutex is the shared /var/lock/ax6-net-apply.lock flock also
  taken (bounded) by ax6-zerotier-reconcile and ax6-openclash-zerotier-bypass.
  set_firewall runs the bypass under this lock and passes
  AX6_NET_APPLY_LOCK_HELD=1, so it never waits on its own held lock.
- Long waits must not hold procd_lock (fd 1000) or the reload lock (fd 9):
  - start_service releases any inherited apply lock at entry; its background
    child clears ax6_apply_lock_held and fds 8/1000:
    `( ax6_apply_lock_held=0; exec 8>&- 1000>&-; check_core_status "start" ) &`
  - reload_service restore stays synchronous but releases fds 9+1000 before
    check_core_status (`exec 9>&- 1000>&-; check_core_status`).
- stop_service writes a stop token; start_service/check_core_status record it;
  start_fail sees a changed token and exits without persisting enable=0.
- Only the short mutation sections acquire the apply lock:
  - TUN route/rule mutation block in check_core_status and the final
    change_dnsmasq/apply block;
  - reload_service firewall/manual/revert branches and stop_service revert.
- check_core_status does revert_firewall once inside the apply lock before
  rebuilding (TUN branch or final block, guarded by ax6_core_reverted).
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
import os
import stat
import sys
import tempfile

BEGIN = "# AX6 apply serialization v1 begin"
END = "# AX6 apply serialization v1 end"

HELPER = '''# AX6 apply serialization v1 begin
# Serialize firewall mutation sections without holding this lock during
# long core/TUN waits. Callers release procd_lock (fd 1000) and reload lock
# (fd 9) before waiting; fw4 include can then finish within its 30s timeout.
# RT-08: /var/lock/ax6-net-apply.lock is shared with ax6-zerotier-reconcile
# and ax6-openclash-zerotier-bypass (bounded flock, unified net apply lock).
ax6_apply_lock_acquire()
{
   [ "${ax6_apply_lock_held:-0}" = "1" ] && return 0
   if command -v flock >/dev/null 2>&1; then
      local ax6_apply_lock_file=${AX6_APPLY_LOCK_FILE:-${AX6_NET_APPLY_LOCK_FILE:-/var/lock/ax6-net-apply.lock}}
      local ax6_apply_lock_tries=${AX6_APPLY_LOCK_TRIES:-${AX6_NET_APPLY_LOCK_TRIES:-12}}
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
ax6_stop_token_changed()
{
   local ax6_stop_token_now=
   [ ! -r "${AX6_STOP_TOKEN_FILE:-/tmp/ax6-openclash-stop.token}" ] || read -r ax6_stop_token_now < "${AX6_STOP_TOKEN_FILE:-/tmp/ax6-openclash-stop.token}"
   [ "$ax6_stop_token_now" != "${ax6_check_stop_token:-}" ]
}
ax6_close_fd_if_open()
{
   local ax6_fd=$1
   case "$ax6_fd" in ''|*[!0-9]*) return 0 ;; esac
   if [ -e "/proc/self/fd/$ax6_fd" ] || [ -e "/dev/fd/$ax6_fd" ]; then
      eval "exec ${ax6_fd}>&-" 2>/dev/null || true
   fi
}
ax6_apply_lock_release()
{
   [ "${ax6_apply_lock_held:-0}" = "1" ] || return 0
   flock -u 8 2>/dev/null || true
   ax6_close_fd_if_open 8
   ax6_apply_lock_held=0
   return 0
}
# AX6 apply serialization v1 end
'''

HEAD = 'check_core_status()\n{\n   TUN_WAIT=0\n'

TUN = '''      if [ -n "$(pidof clash)" ]; then
         while ( [ -n "$(pidof clash)" ] && [ -n "$(ip -6 rule show |grep 2022)" ] && [ "$CORE_WAIT" -le 10 ] )
'''
TUN_LOCKED = '''      ax6_apply_lock_acquire || return 1
      if ax6_stop_token_changed; then
         LOG_WARN "stop requested during core check; skip firewall restore"
         return 0
      fi
      if [ -n "$(pidof clash)" ]; then
         revert_firewall
         ax6_core_reverted=1
         while ( [ -n "$(pidof clash)" ] && [ -n "$(ip -6 rule show |grep 2022)" ] && [ "$CORE_WAIT" -le 10 ] )
'''

FINAL = '   # redirect dns setting after core started, prevent core dns lookup failure\n'
FINAL_LOCKED = '''   ax6_apply_lock_acquire || return 1
   if ax6_stop_token_changed; then
      LOG_WARN "stop requested during core check; skip firewall restore"
      return 0
   fi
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
      if ! ax6_apply_lock_acquire; then
         LOG_WARN "AX6 stop_service: apply lock busy after timeout; proceeding with cleanup"
      fi
      revert_firewall
'''

START = '      check_core_status "start" &\n'
START_NEW = '      ( ax6_apply_lock_held=0; ax6_close_fd_if_open 8; ax6_close_fd_if_open 1000; check_core_status "start" ) &\n'

RESTORE = '''   if pidof clash >/dev/null && [ "$enable" == "1" ] && [ "$1" == "restore" ]; then
      do_run_mode
      # used for config subscribe, not background for avoiding system unready
      check_core_status
   fi
'''
START_SERVICE_HEAD = '''start_service()
{
   enable=$(uci_get_config "enable")
'''
START_SERVICE_LOCKED = '''start_service()
{
   ax6_check_stop_token=$(cat ${AX6_STOP_TOKEN_FILE:-/tmp/ax6-openclash-stop.token} 2>/dev/null)
   ax6_apply_lock_release
   enable=$(uci_get_config "enable")
'''

START_FAIL = '''start_fail()
{
   uci -q set openclash.config.enable=0
   uci -q commit openclash
   stop
   exit 0
}
'''
START_FAIL_NEW = '''start_fail()
{
   # AX6 stop-intent guard: a concurrent stop while the long start/restore
   # wait is running may kill the core. Never persist enable=0 in that case.
   ax6_now_stop_token=
   [ ! -r ${AX6_STOP_TOKEN_FILE:-/tmp/ax6-openclash-stop.token} ] || read -r ax6_now_stop_token < ${AX6_STOP_TOKEN_FILE:-/tmp/ax6-openclash-stop.token}
   if [ "$ax6_now_stop_token" != "${ax6_check_stop_token:-}" ]; then
      LOG_WARN "stop requested during core check; exit without disabling OpenClash"
      ax6_apply_lock_release
      exit 0
   fi
   # AX6 RT-03 deadlock guard: release apply/reload/procd locks before invoking stop.
   ax6_apply_lock_release
   ax6_close_fd_if_open 9
   ax6_close_fd_if_open 1000
   uci -q set openclash.config.enable=0
   uci -q commit openclash
   stop
   exit 0
}
'''
STOP_HEAD = '''stop_service()
{
   get_config
'''
STOP_HEAD_NEW = '''stop_service()
{
   printf '%s %s\\n' "$(date +%s)" "$$" > ${AX6_STOP_TOKEN_FILE:-/tmp/ax6-openclash-stop.token} 2>/dev/null
   get_config
'''

RESTORE_NEW = '''   if pidof clash >/dev/null && [ "$enable" == "1" ] && [ "$1" == "restore" ]; then
      do_run_mode
      # AX6 apply serialization v1: restore may wait for core/TUN for minutes.
      # Record the stop token before releasing the locks; then release
      # procd_lock (fd 1000) and reload lock (fd 9) and keep the caller's
      # synchronous ordering. Mutation sections take the shared apply mutex.
      ax6_check_stop_token=$(cat ${AX6_STOP_TOKEN_FILE:-/tmp/ax6-openclash-stop.token} 2>/dev/null)
      ax6_close_fd_if_open 9
      ax6_close_fd_if_open 1000
      check_core_status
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
        die("inject-apply-lock: synchronous restore branch missing/duplicated")
    if text.count("ax6_apply_lock_release()") != 1 or text.count("   ax6_apply_lock_release\n") != 3:
        die("inject-apply-lock: start_service/start_fail apply lock release missing/duplicated")
    if text.count(START_SERVICE_LOCKED) != 1:
        die("inject-apply-lock: start_service header release block missing/duplicated")
    if text.count(START_FAIL_NEW) != 1 or text.count(STOP_HEAD_NEW) != 1:
        die("inject-apply-lock: stop-intent guard missing/duplicated")
    if text.count('${AX6_STOP_TOKEN_FILE:-/tmp/ax6-openclash-stop.token}') < 5:
        die("inject-apply-lock: stop token references missing")
    for old in (FW, MAN, REV, STOP, START, RESTORE, START_FAIL, STOP_HEAD):
        if text.count(old):
            die("inject-apply-lock: unpatched anchor still present")
    return 0


def apply(text):
    if BEGIN in text:
        check(text)
        return text
    for old in (HEAD, TUN, FINAL, FW, MAN, REV, STOP, START, RESTORE, START_SERVICE_HEAD, START_FAIL, STOP_HEAD):
        if text.count(old) != 1:
            die("inject-apply-lock: anchor missing/ambiguous (%r)" % old.splitlines()[0])
    head_new = HELPER + HEAD.replace('   TUN_WAIT=0\n', '   TUN_WAIT=0\n   ax6_core_reverted=0\n   [ "${ax6_check_stop_token+x}" = x ] || ax6_check_stop_token=$(cat ${AX6_STOP_TOKEN_FILE:-/tmp/ax6-openclash-stop.token} 2>/dev/null)\n')
    out = text.replace(HEAD, head_new, 1)
    out = out.replace(TUN, TUN_LOCKED, 1)
    out = out.replace(FINAL, FINAL_LOCKED, 1)
    out = out.replace(FW, FW_LOCKED, 1)
    out = out.replace(MAN, MAN_LOCKED, 1)
    out = out.replace(REV, REV_LOCKED, 1)
    out = out.replace(STOP, STOP_LOCKED, 1)
    out = out.replace(START, START_NEW, 1)
    out = out.replace(RESTORE, RESTORE_NEW, 1)
    out = out.replace(START_SERVICE_HEAD, START_SERVICE_LOCKED, 1)
    out = out.replace(START_FAIL, START_FAIL_NEW, 1)
    out = out.replace(STOP_HEAD, STOP_HEAD_NEW, 1)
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
        _mode = stat.S_IMODE(os.stat(target).st_mode)
        out = apply(text)
    except SystemExit:
        return 2
    directory = os.path.dirname(os.path.abspath(target))
    fd, tmp = tempfile.mkstemp(prefix=".openclash-applylock.", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(out)
        os.chmod(tmp, _mode)
        os.replace(tmp, target)
        tmp = None
    except OSError as exc:
        sys.stderr.write("cannot write %s: %s\n" % (target, exc))
        return 2
    finally:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    print("inject-apply-lock: applied")
    return 0


if __name__ == "__main__":
    sys.exit(main())
