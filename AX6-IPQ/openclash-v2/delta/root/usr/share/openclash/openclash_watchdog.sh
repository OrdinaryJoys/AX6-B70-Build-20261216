#!/bin/sh
# Inline Ruby snippets in this service contain UTF-8 source.
export LC_ALL=C.UTF-8
. /usr/share/openclash/log.sh
. /lib/functions.sh
. /usr/share/openclash/openclash_ps.sh
. /usr/share/openclash/uci.sh

LOG_FILE="/tmp/openclash.log"
CFG_UPDATE_INT=0
CFG_LAST_INTERVAL=
ax6_sub_gate=/tmp/lock/openclash_subs.maintenance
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
   /usr/sbin/ax6-guard-event watchdog || return 1
   local watchdog_pid=$$
   (
      ax6_watchdog_leave_group "$watchdog_pid" || exit 1
      case "$1" in
         subscribe) exec /usr/sbin/ax6-guard-v2 oc-interval "$cfg_update_interval" ;;
         recover) exec /usr/share/openclash/openclash.sh --ax6-recover ;;
         jobs) ax6_job_recover ;;
         stop)
            uci -q set openclash.config.enable=0 && uci -q commit openclash || exit 1
            exec /etc/init.d/openclash stop ;;
         *) exit 1 ;;
      esac
   ) 9>&-
}

ax6_watchdog_maintenance()
{
   flock -n 8 || return 1
   [ ! -e "$ax6_sub_pending" ] && [ ! -L "$ax6_sub_pending" ] || return 1
   ax6_watchdog_tick 8>&-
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

ax6_watchdog_tick()
{
CORE_JSON=$(ubus call service list '{"name":"openclash"}' 2>/dev/null)
if [ -z "$CORE_JSON" ]; then
   /usr/sbin/ax6-guard-event watchdog
   return 1
else
   # stop signals the watchdog itself, this exits it when the core vanished otherwise
   if [ -z "$(echo "$CORE_JSON" | jsonfilter -e '@.openclash.instances.openclash')" ]; then
      /usr/sbin/ax6-guard-event watchdog || return 1
      LOG_WATCHDOG "OpenClash Service Not Running, Exit..."
      exit 0
   fi
   # procd drops the respawn table once it gave up on the core (crash loop)
   if [ "$(echo "$CORE_JSON" | jsonfilter -e '@.openclash.instances.openclash.running')" != "true" ] \
      && [ -z "$(echo "$CORE_JSON" | jsonfilter -e '@.openclash.instances.openclash.respawn.retry')" ]; then
      ax6_watchdog_launch stop >/dev/null 2>&1 || {
         LOG_WATCHDOG "AX6 watchdog stop failed or child cgroup unavailable"
         return 1
      }
      exit 0
   fi
fi

## Porxy history
   /usr/share/openclash/openclash_history_get.sh

## Log File Size Manage:
   LOGSIZE=`ls -l /tmp/openclash.log |awk '{print int($5/1024)}'`
   if [ "$LOGSIZE" -gt "$log_size" ]; then
      : > /tmp/openclash.log
      LOG_WATCHDOG "Log Size Limit, Clean Up All Log Records..."
   fi

   # The restricted core runs no TUN, TPROXY, UPnP or DNS hijack.
   # Reordering arbitrary fw4 rules (including comment-only bypasses)
   # would overwrite the start receipt while a subscription is active.
   # The read-only health probe and signed lease own this decision.
   return 0
}

# procd signals the shell for a normal stop. An external sleep can
# outlive the shell (and hold its network namespace) for a whole minute.
# Keep the timer inside ash. No writer, path or inherited maintenance
# lock is needed during the wait. The Guard run directory is root-only.
ax6_timer_init()
{
   local d
   d=$(mktemp -d /tmp/ax6-guard-v2/watch.XXXXXX) || return 1
   (umask 077; mkfifo "$d/timer") || { rmdir "$d"; return 1; }
   exec 9<>"$d/timer"
   rm "$d/timer" && rmdir "$d"
}

ax6_timer_wait()
{
   local start finish rest
   IFS=' ' read -r start rest < /proc/uptime || return 1
   IFS= read -r -t "$1" rest <&9 && return 1
   IFS=' ' read -r finish rest < /proc/uptime || return 1
   # BusyBox reports a timeout like EOF. Validate elapsed centiseconds
   # so a missing read feature or bad descriptor never starts a hot loop.
   start=${start%.*}${start#*.}
   finish=${finish%.*}${finish#*.}
   case "$start:$finish" in ''|:*|*:|*[!0-9:]*) return 1 ;; esac
   while [ "${start#0}" != "$start" ] && [ -n "${start#0}" ]; do start=${start#0}; done
   while [ "${finish#0}" != "$finish" ] && [ -n "${finish#0}" ]; do finish=${finish#0}; done
   [ "$((finish - start))" -ge "$(($1 * 100 - 2))" ]
}

ax6_timer_init || exit 1

# V2 has no router self-proxy, streaming selector or route writer.
# Read only the fields used here. The due action must independently
# confirm the committed interval and the active core transaction.
while :;
do
   log_size=$(uci_get_config "log_size" || echo 1024)
   cfg_update=$(uci_get_config "auto_update")
   cfg_update_mode=$(uci_get_config "config_auto_update_mode")
   cfg_update_interval=$(uci_get_config "config_update_interval" || echo 60)
#wait for core start complete
# AX6 PF-04 R1: boot execs /etc/rc.d/S99openclash (not /etc/init.d/openclash),
# so the old guard missed the running boot init. Match both paths, bounded.
ax6_wait_inits=0
while ( [ -n "$(unify_ps_pids "/etc/init.d/openclash")" ] || [ -n "$(unify_ps_pids "/etc/rc.d/S99openclash")" ] ) && [ "$ax6_wait_inits" -lt 180 ]
do
   ax6_timer_wait 1 || exit 1
   ax6_wait_inits=$((ax6_wait_inits + 1))
done >/dev/null 2>&1
[ "$ax6_wait_inits" -lt 180 ] || LOG_WATCHDOG "PF-04: OpenClash init wait exceeded 180s; continuing watchdog"


   if ! ax6_watchdog_prepare || ! ax6_watchdog_maintenance 8>>"$ax6_sub_gate"; then
      ax6_timer_wait 60 || exit 1
      continue
   fi
   # Never hold the maintenance lock during automatic subscription updates.
   # OIX requires another core and is outside the protected startup profile.

   case "$cfg_update_interval" in ''|0*|*[!0-9]*) cfg_update_interval= ;; esac
   if [ "$cfg_update:$cfg_update_mode" = 1:1 ] && [ -n "$cfg_update_interval" ] &&
      [ "${#cfg_update_interval}" -le 8 ]; then
      if [ "$CFG_LAST_INTERVAL" != "$cfg_update_interval" ]; then
         CFG_UPDATE_INT=0
         CFG_LAST_INTERVAL=$cfg_update_interval
      fi
      if [ "$CFG_UPDATE_INT" -ge "$cfg_update_interval" ]; then
         CFG_UPDATE_INT=0
         ax6_watchdog_launch subscribe || LOG_WATCHDOG "AX6 subscription worker failed"
      fi
      CFG_UPDATE_INT=$((CFG_UPDATE_INT + 1))
   else
      CFG_UPDATE_INT=0
      CFG_LAST_INTERVAL=
   fi
   ax6_timer_wait 60 || exit 1
done 2>/dev/null
