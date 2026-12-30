#!/usr/bin/env python3
"""Backport checked subscription unwind to the reviewed B84b Bash worker."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile

BEFORE = '64214ab550a69345323fc91a924ed99f9e35c4a658c72dcb862ae1ed17867082'
AFTER = 'cebd39db98b9a63191cf059bc7f3e0cbc95b450b4a42094e312b207b5a4816b9'
WATCH_BEFORE = '694b2d57154f02b09a0ec8fd1c466842ba89033bde86b7f33f5a35cbb53d9598'
WATCH_AFTER = '6849c92c6c8251addb5eea09a82aab24dcec674b6af26adbf48b1a8064b60be1'
LOCK = '''# Use a stable inode. No other subscription or recovery may enter.
exec 1000>&-
exec 889>>"/tmp/lock/openclash_subs.lock" || exit 1
flock -n 889 || exit 1

# Let Bash keep the lock in a saved close-on-exec descriptor for the
# entire worker, including config/UCI, validation and commit helpers.
{
'''

# Shared by the Bash subscriber and BusyBox ash watchdog. Read starttime
# after the final ") " in /proc/stat. Process names may contain parentheses.
IDENTITY = r'''ax6_sub_gate=/tmp/lock/openclash_subs.maintenance
ax6_sub_pending=/tmp/lock/openclash_subs.pending
ax6_sub_watch=/tmp/lock/openclash_subs.watch

ax6_sub_start()
{
   local stat rest
   case "$1" in ''|*[!0-9]*|0*) return 1 ;; esac
   IFS= read -r stat < "/proc/$1/stat" || return 1
   rest=${stat##*) }
   [ "$stat" != "$rest" ] && [ "${stat%% *}" = "$1" ] || return 1
   # Only the state character and integer fields remain here.
   local IFS=' '
   set -- $rest
   case "$1" in R|S|D|I) ;; *) return 1 ;; esac
   case "${20:-}" in ''|*[!0-9]*) return 1 ;; esac
   printf '%s\n' "${20}"
}

ax6_sub_write()
{
   local tmp
   [ ! -d "$1" ] && [ ! -L "$1" ] || return 1
   tmp=$(mktemp "$1.XXXXXX") || return 1
   printf '%s\n' "$2" >"$tmp" && command mv -f "$tmp" "$1" && return 0
   rm -f "$tmp"
   return 1
}
'''

HELPERS = '\n# AX6 subscription unwind\n' + IDENTITY + r'''
ax6_sub_token()
{
   local token path=/tmp/ax6-openclash-stop.token
   [ ! -L "$path" ] || return 1
   if [ ! -e "$path" ]; then echo absent; return 0; fi
   [ -f "$path" ] || return 1
   local rest
   {
      IFS= read -r token && [[ "$token" =~ ^[0-9]+\ [1-9][0-9]*$ ]] || return 1
      if IFS= read -r rest || [ -n "$rest" ]; then return 1; fi
   } < "$path"
   printf '%s\n' "$token"
}

ax6_sub_pid()
{
   local reply running pid
   reply=$(ubus -t 5 call service list "{\"name\":\"$1\"}") || return 1
   running=$(printf '%s\n' "$reply" | jsonfilter -e "@['$1'].instances['$1'].running") &&
      [ "$running" = true ] || return 1
   pid=$(printf '%s\n' "$reply" | jsonfilter -e "@['$1'].instances['$1'].pid") || return 1
   case "$pid" in ''|*[!0-9]*|0*) return 1 ;; esac
   printf '%s\n' "$pid"
}

ax6_sub_watch_ready()
{
   local pid ticks registered
   [ -f "$ax6_sub_watch" ] && [ ! -L "$ax6_sub_watch" ] &&
      IFS= read -r registered < "$ax6_sub_watch" &&
      pid=$(ax6_sub_pid openclash-watchdog) && ticks=$(ax6_sub_start "$pid") &&
      [ "$registered" = "$pid:$ticks" ]
}

ax6_sub_identity()
{
   local boot token pid ticks
   IFS= read -r boot < /proc/sys/kernel/random/boot_id &&
      [ "${#boot}" = 36 ] && token=$(ax6_sub_token) &&
      [ "$(uci_get_config enable)" = 1 ] &&
      pid=$(ax6_sub_pid openclash) && [ "$(pidof clash)" = "$pid" ] &&
      ticks=$(ax6_sub_start "$pid") && [ "$token" = "$(ax6_sub_token)" ] || return 1
   printf 'v1:%s:%s:%s:%s\n' "$boot" "$pid" "$ticks" "$token"
}

ax6_sub_same()
{
   local now
   now=$(ax6_sub_identity) && [ -n "$now" ] && [ "$now" = "$ax6_sub_owner" ]
}

ax6_sub_reload()
{
   # rc.common may have to wait for another start/stop. Validate the same
   # owner again in reload_service once procd and reload locks are held.
   local identity=${ax6_sub_owner#v1:*:}
   AX6_JOB_STOP_EXPECTED="${ax6_sub_owner##*:}" AX6_SUB_CORE_PID="${identity%%:*}" \
      /etc/init.d/openclash reload "$1" 5>&- 8>&- 889>&- 1000>&- >/dev/null 2>&1
}

ax6_sub_recover_locked()
{
   local quarantined="$ax6_sub_pending.failed"
   [ -f "$ax6_sub_pending" ] && [ ! -L "$ax6_sub_pending" ] || return 1
   # One orphan attempt, never an unbounded retry. A failed, interrupted or
   # superseded recovery leaves evidence but cannot run again on another core.
   [ ! -d "$quarantined" ] && [ ! -L "$quarantined" ] &&
      command mv -f "$ax6_sub_pending" "$quarantined" || return 1
   ax6_sub_owner=$(ax6_sub_identity) &&
      printf '%s\n' "$ax6_sub_owner" | cmp -s "$quarantined" - &&
      ax6_sub_same && ax6_sub_reload restore && ax6_sub_same &&
      rm -f "$quarantined"
}

ax6_sub_recover()
{
   flock -n 8 && ax6_sub_recover_locked 8>&- 889>&-
}

ax6_sub_unwind()
{
   local failed=0
   ax6_sub_cleaning=1
   if [ "$ax6_sub_restore" = 1 ]; then
      ax6_sub_restore=0
      if ! ax6_sub_same || ! ax6_sub_reload restore || ! ax6_sub_same ||
         ! rm -f "$ax6_sub_pending"; then
         LOG_ERROR "AX6 subscription: restore failed or core superseded"
         failed=1
      fi
   fi
   ax6_sub_cleaning=0
   [ "$failed" = 0 ] && [ "$ax6_sub_abort" = 0 ] || {
      ax6_sub_abort=1
      exit_code=1
      return 1
   }
}

ax6_sub_publish()
{
   # /tmp and /etc/openclash/config can be different filesystems. Rename
   # only a complete sibling. Never report success for a partial write.
   local parent=${CONFIG_FILE%/*}
   [ "$parent" != "$CONFIG_FILE" ] || parent=.
   [ -n "$parent" ] && [ -d "$parent" ] && [ ! -L "$parent" ] &&
      [ ! -d "$CONFIG_FILE" ] && [ ! -L "$CONFIG_FILE" ] &&
      [ -f "$CFG_FILE" ] && [ -s "$CFG_FILE" ] && [ ! -L "$CFG_FILE" ] || return 1
   ax6_sub_stage=$(mktemp "$parent/.ax6-sub.XXXXXX") || return 1
   cat "$CFG_FILE" >"$ax6_sub_stage" && cmp -s "$CFG_FILE" "$ax6_sub_stage" ||
      return 1
   if [ "$ax6_direct" = 1 ] && ! ax6_sub_same; then return 1; fi
   local need=0
   if [ "$CONFIG_FILE" = "$CONFIG_PATH" ] && [ "$norestart" -eq 0 ]; then need=1; fi
   ax6_job_swap "$ax6_sub_stage" "$CONFIG_FILE" "$need" || return 1
   ax6_sub_stage=
   rm -f "$CFG_FILE"
}

ax6_sub_exit()
{
   local status="$1"
   ax6_sub_cleaning=1
   trap - EXIT
   trap 'ax6_sub_abort=1; status=1' HUP INT TERM
   ax6_sub_unwind || status=1
   if [ "$ax6_sub_abort" = 1 ]; then status=1; restart=0; fi
   [ -z "$ax6_sub_stage" ] || rm -f "$ax6_sub_stage"
   [ -z "$ax6_sub_dir" ] || rm -rf "$ax6_sub_dir"
   if [ "$status" != 0 ]; then AX6_JOB_ABORT=1; fi
   dec_job_counter_and_restart "$restart" 889>&- 1000>&- || status=1
   exit "$status"
}

ax6_sub_paused()
{
   ax6_sub_watch_ready && ax6_sub_owner=$(ax6_sub_identity) &&
      ax6_sub_write "$ax6_sub_pending" "$ax6_sub_owner" || return 1
   ax6_sub_restore=1
   if ! ax6_sub_same || ! ax6_sub_reload revert || ! ax6_sub_same; then
      ax6_sub_abort=1
   else
      sleep 3
      if ax6_sub_same; then config_download; else ax6_sub_abort=1; fi
   fi
   ax6_sub_unwind
}

ax6_sub_direct()
{
   # The parent holds the locks. No service, download or helper inherits them.
   flock -n 8 && ax6_sub_paused 8>&- 889>&-
}

ax6_sub_restore=0
ax6_sub_abort=0
ax6_sub_cleaning=0
ax6_sub_dir=
ax6_sub_stage=
if [ -e "$ax6_sub_pending" ] || [ -L "$ax6_sub_pending" ]; then
   ax6_sub_recover 8>>"$ax6_sub_gate" || {
      LOG_ERROR "AX6 subscription: orphan restore blocked; inspect pending state"
      exit 1
   }
fi
[ "$1" != --ax6-recover ] || exit 0

inc_job_counter || exit 1
trap 'ax6_sub_exit "$?"' EXIT
trap 'ax6_sub_abort=1; [ "$ax6_sub_cleaning" = 1 ] || exit 1' HUP INT TERM
ax6_sub_dir=$(mktemp -d /tmp/ax6-openclash-sub.XXXXXX) || exit 1
# End AX6 subscription unwind
'''
DIRECT = '''      if ! ax6_sub_direct 8>>"$ax6_sub_gate"; then
         ax6_sub_abort=1
         config_error
         return 1
      fi
'''

WD_GATE = r'''
# Terminating the watchdog also tears down its procd cgroup. A child
# that can initiate stop must survive that teardown, including a restore
# whose TUN check escalates to start_fail. Never move the watchdog itself.
ax6_watchdog_leave_group()
{
   local pid rest row
   if [ ! -e /proc/self/cgroup ] && [ ! -e /sys/fs/cgroup/cgroup.subtree_control ]; then
      return 0
   fi
   # ash retains the parent's $$ inside (...). read is a builtin and
   # /proc/self/stat identifies the actual child about to exec.
   IFS=' ' read -r pid rest < /proc/self/stat || return 1
   case "$pid" in ''|0*|1|*[!0-9]*) return 1 ;; esac
   [ "$pid" != "$1" ] || return 1
   while IFS= read -r row; do
      case "$row" in
         0::/services/openclash-watchdog/*)
            printf '%s\n' "$pid" > /sys/fs/cgroup/cgroup.procs || return 1
            grep -Fxq '0::/' "/proc/$pid/cgroup" || return 1
            return 0 ;;
         0::/*) return 0 ;;
      esac
   done < "/proc/$pid/cgroup" || return 1
   # No unified hierarchy on a kernel with only cgroup v1.
   [ ! -e /sys/fs/cgroup/cgroup.subtree_control ]
}

ax6_watchdog_launch()
{
   local watchdog_pid=$$
   (
      ax6_watchdog_leave_group "$watchdog_pid" || exit 1
      case "$1" in
         subscribe) exec /usr/share/openclash/openclash.sh ;;
         recover) exec /usr/share/openclash/openclash.sh --ax6-recover ;;
         jobs) ax6_job_recover ;;
         stop)
            uci -q set openclash.config.enable=0 && uci -q commit openclash || exit 1
            exec /etc/init.d/openclash stop ;;
         *) exit 1 ;;
      esac
   )
}

ax6_watchdog_maintenance()
{
   flock -n 8 || return 1
   [ ! -e "$ax6_sub_pending" ] && [ ! -L "$ax6_sub_pending" ] || return 1
   ax6_watchdog_tick 8>&-
}

ax6_watchdog_streams()
{
   flock -n 8 || return 1
   [ ! -e "$ax6_sub_pending" ] && [ ! -L "$ax6_sub_pending" ] || return 1
   ax6_watchdog_select 8>&-
}

ax6_watchdog_prepare()
{
   local ticks registered
   ticks=$(ax6_sub_start "$$") || return 1
   if [ ! -f "$ax6_sub_watch" ] || [ -L "$ax6_sub_watch" ] ||
      ! IFS= read -r registered < "$ax6_sub_watch" || [ "$registered" != "$$:$ticks" ]; then
      ax6_sub_write "$ax6_sub_watch" "$$:$ticks" || return 1
   fi
   if [ -e "$ax6_sub_pending" ] || [ -L "$ax6_sub_pending" ]; then
      ax6_watchdog_launch recover >/dev/null 2>&1 || {
         LOG_WATCHDOG "AX6 subscription restore deferred or quarantined"
         return 1
      }
   fi
   # Run before taking any maintenance lock. Normal idle cycles never
   # fork a recovery child. A busy submitter is left alone.
   if ax6_job_due; then
      ax6_watchdog_launch jobs >/dev/null 2>&1 ||
         LOG_WATCHDOG "AX6 job recovery deferred or held"
   fi
   return 0
}
'''

def watchdog_edit(s):
    before,loop=s.split('\nwhile :;\ndo\n')
    cfg,body=loop.split('#check the clash service status\n')
    maintenance,body=body.split('##Dler Cloud Checkin\n')
    automatic,body=body.split('##STREAMING_UNLOCK_CHECK\n')
    streams,after=body.split('   sleep 60\ndone 2>/dev/null')
    maintenance = maintenance.replace("""      uci -q set openclash.config.enable=0
      uci -q commit openclash
      /etc/init.d/openclash stop >/dev/null 2>&1
""", """      ax6_watchdog_launch stop >/dev/null 2>&1 || {
         LOG_WATCHDOG "AX6 watchdog stop failed or child cgroup unavailable"
         return 1
      }
""")
    automatic = automatic.replace(' && /usr/share/openclash/openclash.sh\n',
                                  ' && {\n'
                                  '            ax6_watchdog_launch subscribe || LOG_WATCHDOG "AX6 subscription worker failed"\n'
                                  '         }\n')
    return (before + '\n' + IDENTITY + WD_GATE +
            '\nax6_watchdog_tick()\n{\n' + maintenance + '\n   return 0\n}\n' +
            '\nax6_watchdog_select()\n{\n' + streams + '\n   return 0\n}\n' +
            '\nwhile :;\ndo\n' + cfg + '''
   if ! ax6_watchdog_prepare || ! ax6_watchdog_maintenance 8>>"$ax6_sub_gate"; then
      sleep 60
      continue
   fi
   # Never hold the maintenance lock during automatic subscription updates.
''' + automatic + '''
   ax6_watchdog_streams 8>>"$ax6_sub_gate"
   sleep 60
done 2>/dev/null''' + after)

def edit(s):
    s = s.replace('. /lib/functions/procd.sh\n', '')
    s = s[:s.index('set_lock() {')] + LOCK + s[s.index('LOGTIME='):]
    s = s.replace('\ninc_job_counter\n', HELPERS)
    s = s[:s.index('kill_streaming_unlock() {')] + s[s.index('config_test()\n'):]
    s = s.replace('CFG_FILE="/tmp/$name.yaml"', 'CFG_FILE="$ax6_sub_dir/stage.yaml"')
    s = s.replace('/tmp/yaml_sub_status', '$ax6_sub_dir/yaml_sub_status')
    s = s.replace('rm -f $ax6_sub_dir/yaml_sub_status', 'rm -f "$ax6_sub_dir/yaml_sub_status"')
    s = s.replace('cat $ax6_sub_dir/yaml_sub_status', 'cat "$ax6_sub_dir/yaml_sub_status"')
    a = s.index('\nchange_dns()\n')
    b = s.index('\nconfig_download_direct()\n', a)
    s = s[:a] + s[b:]
    a = s.index('      kill_streaming_unlock\n', s.index('\nconfig_download_direct()\n'))
    b = s.index('\n      if [ "$DOWNLOAD_RESULT"', a)
    s = s[:a] + DIRECT + s[b:]
    s = ''.join(line for line in s.splitlines(True) if line.strip() != 'change_dns')
    s = s.replace('sub_info_get()\n{\n', 'sub_info_get()\n{\n   [ "$ax6_sub_abort" = 0 ] || return 1\n')
    s = s.replace('dec_job_counter_and_restart "$restart"\ndel_lock\n', '')
    # A failed comparison is not a changed file. Do not claim failed moves.
    s = s.replace('cmp -s "$CONFIG_FILE" "$CFG_FILE"\n      if [ "$?" -ne 0 ]; then',
                  'cmp -s "$CONFIG_FILE" "$CFG_FILE"\n      local ax6_cmp=$?\n'
                  '      if [ "$ax6_cmp" -gt 1 ]; then config_error; return 1; fi\n'
                  '      if [ "$ax6_cmp" -ne 0 ]; then')
    s = s.replace('mv "$CFG_FILE" "$CONFIG_FILE" 2>/dev/null',
                  'ax6_sub_publish || { ax6_sub_abort=1; config_error; return 1; }')
    s = s.replace('"$sub_headers"\nDOWNLOAD_RESULT=$?', '"$sub_headers" 889>&- 1000>&-\nDOWNLOAD_RESULT=$?')
    s = s.replace(' -age-secret-key "$SECRET_KEY")\n', ' -age-secret-key "$SECRET_KEY") || return 1\n')
    s = s.replace('   " 2>/dev/null >> $LOG_FILE\n   YAML_SUB_STATUS=', '   " 2>/dev/null >> "$LOG_FILE" || return 1\n   YAML_SUB_STATUS=')
    for spaces in (9, 12):
        prefix = ' ' * spaces
        s = s.replace(prefix + 'only_download=1\n' + prefix + 'config_su_check',
                      prefix + 'config_error\n' + prefix + 'return 1')
    s = s.replace('config_download_direct()\n{\n', 'config_download_direct()\n{\n   local ax6_direct=1\n')
    s = s.replace('config_su_check()\n{\n', 'config_su_check()\n{\n'
                  '   if [ "$ax6_direct" = 1 ] && ! ax6_sub_same; then ax6_sub_abort=1; config_error; return 1; fi\n')
    return s.rstrip() + '\n} 889>&-\n'

def run(mode, p):
    watchdog = mode.endswith('-watchdog')
    if watchdog:
        mode = mode[:-len('-watchdog')]
    expected,source=(WATCH_AFTER,WATCH_BEFORE) if watchdog else (AFTER,BEFORE)
    if mode not in ('apply','check') or p.is_symlink() or not p.is_file():
        raise ValueError('invalid worker or action')
    data = p.read_bytes()
    h = hashlib.sha256(data).hexdigest()
    if h == expected:
        return
    if mode != 'apply' or h != source:
        raise ValueError('review subscription revision ' + h)
    updated = (watchdog_edit if watchdog else edit)(data.decode()).encode()
    if hashlib.sha256(updated).hexdigest() != expected:
        raise ValueError('unexpected subscription output')
    subprocess.run(['sh' if watchdog else 'bash','-n'], input=updated, check=True)
    with tempfile.NamedTemporaryFile(dir=p.parent,delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(updated)
            f.close()
            tmp.chmod(p.stat().st_mode & 0o777)
            os.replace(tmp,p)
        finally:
            tmp.unlink(missing_ok=True)

if __name__ == '__main__':
    if len(sys.argv) != 3:
        sys.exit('usage: apply|check openclash.sh or apply-watchdog|check-watchdog openclash_watchdog.sh')
    try:
        run(sys.argv[1],Path(sys.argv[2]))
    except (ValueError, OSError) as e:
        sys.exit(str(e))
    print('AX6 subscription verified', WATCH_AFTER if sys.argv[1].endswith('-watchdog') else AFTER)
