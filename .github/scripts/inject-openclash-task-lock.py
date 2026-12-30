#!/usr/bin/env python3
"""Build-time migration of one OpenClash worker generation. No live updates."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile

# OpenClash e553e82e01c697aefbe1555261a503f425e00ccd, also checked in B84b.
BEFORE = {
    "openclash_ps.sh": "9730659a54f097a2c5f2aacf64ddd8f0e7399a6f520cd84ac057b232f6c4427f",
    "openclash_core.sh": "66d7130b23947a23d255ed2d57f2da0bb3feabbae1fd88af4f81d3de746e6189",
    "openclash_update.sh": "391f14bd749062975a98a10fb7aea3b843cad3544a7b52313ed9d846463dca6c",
    "openclash_chnroute.sh": "ba7c171c7a30f2ef776727f536995a833c67ab1e5ea97ad15b3537e3fbdd343d",
    "openclash_geo.sh": "b0eb374c8868ef06b0673eb14f349dd19dc39fb07228968a3b53bf264e261bdd",
    "openclash_lgbm.sh": "91c169b0d73a918ec6743c681350ef997313bf8b43bfbc46b81680dd416c962f",
}
AFTER = {
    "openclash_ps.sh": "6320a4c0da4cd2a07fa1a6f2cdee45c155b019e81ffd845eb9c33e4e9302b50f",
    "openclash_core.sh": "de042968ee3bc2c86fe11cec1b6052d8e1265f1b15d83f1f67e98c408100b1ed",
    "openclash_update.sh": "b5637e92f48ba417a9a6218fd78c649d91db7fe08beded1063e84ac4b42ba425",
    "openclash_chnroute.sh": "07e857a92a5a5b874852a0ec270304f9d7e6b8dd6498fd09b634c92b599be0ab",
    "openclash_geo.sh": "920f6ddec38f96b755c5fb56cb09d86d205dcabb1bdd46b214496896826d8f27",
    "openclash_lgbm.sh": "eead713f68bea77adb93d65dff18f82d66be2e4fc57e830b856797cf2ae9b49c",
}

# The process helper is also sourced by ash. No global trap, global umask,
# background dispatch or high numbered descriptor in the shared code.
LIB = r'''# AX6 job leases v1 + bounded v2 recovery. /var/run is boot-local. Never delete the lock inode.
ax6_job_token() {
   local p=/tmp/ax6-openclash-stop.token t pid extra tail
   [ ! -L "$p" ] || return 1
   if [ ! -e "$p" ]; then AX6_JOB_STOP=absent; return 0; fi
   [ -f "$p" ] || return 1
   {
      read -r t pid extra && [ -z "$extra" ] || return 1
      if IFS= read -r tail || [ -n "$tail" ]; then return 1; fi
   } < "$p"
   case "$t" in ''|*[!0-9]*) return 1 ;; esac
   case "$pid" in ''|0*|*[!0-9]*) return 1 ;; esac
   AX6_JOB_STOP="$t:$pid"
}

ax6_job_self() {
   # The kernel reports the calling shell even in ash subshells where $$
   # still denotes the parent. Read via a builtin, without forking cat.
   IFS=' ' read -r AX6_JOB_SELF _ < /proc/self/stat
}

ax6_job_alive() {
   local row fields
   case "$1" in ''|0*|*[!0-9]*) return 2 ;; esac
   # 1 = definitely gone, 2 = unreadable or unknown. Never reap on 2.
   [ -d "/proc/$1" ] || return 1
   if ! IFS= read -r row < "/proc/$1/stat"; then
      [ ! -d "/proc/$1" ] && return 1
      return 2
   fi
   # Field 2 (comm) can contain whitespace and ')' characters.
   fields=${row##*) }
   [ "$fields" != "$row" ] || return 2
   case "$fields" in *[!a-zA-Z0-9\ -]*) return 2 ;; esac
   set -- $fields
   [ "$#" -ge 20 ] || return 2
   case "$1" in Z|X|x) return 1 ;; esac
   case "${20}" in ''|*[!0-9]*) return 2 ;; esac
   AX6_JOB_TICKS=${20}
}

ax6_job_valid_class() {
   case "$1" in
      sub|update|install|core|lgbm|chnroute|geo|geoip|geosite|geoasn|ipdb) return 0 ;;
   esac
   return 1
}

# An ordinary worker owns FD 5 across its synchronous helpers. A helper
# which outlives the parent keeps the class busy, never the global lock.
ax6_job_fence() {
   local path="$AX6_JOB_DIR/worker.$1"
   [ ! -L "$path" ] && { [ ! -e "$path" ] || [ -f "$path" ]; } || return 1
   if [ "$2" = probe ]; then
      [ ! -e "$path" ] || flock -n 4 4>>"$path"
   else
      [ ! -e /proc/self/fd/5 ] && [ ! -L /proc/self/fd/5 ] || return 1
      exec 5>>"$path" || return 1
      AX6_JOB_FENCED=1
      flock -n 5
   fi
}

ax6_job_clear_fence() {
   if [ "${AX6_JOB_FENCED:-0}" = 1 ]; then
      exec 5>&-
      AX6_JOB_FENCED=0
   fi
}

ax6_job_upgrade_clear() {
   [ ! -e /etc/ax6-openclash-transaction/state ] && [ ! -L /etc/ax6-openclash-transaction/state ]
}

ax6_job_locked() {
   local op="$1" flag="$2" retry=0 boot version prior phase intent resume claimant extra
   local db="$AX6_JOB_DIR/state" tmp="$AX6_JOB_DIR/next" rows='' kinds='|' owners='|'
   local pid tick kind found=0 ended=0 owner seen=0
   local retries=0 dirty=0 child=0 abandon=0 tail marker next='' v2=0
   AX6_JOB_PHASE=''
   AX6_JOB_ABANDON=0
   # B84b flock has no -w. Each attempt yields to an external applet.
   # Give short transactions a fast path. For sustained contention stagger
   # waiters via OpenWrt's ucode (BusyBox sleep rejects fractions). The
   # fallback is for development hosts with coreutils and no ucode.
   while ! flock -n 6; do
      retry=$((retry + 1))
      [ "$retry" -lt 64 ] || return 1
      if [ "$retry" -ge 24 ] && [ $((retry % 4)) = 0 ]; then
         if command -v ucode >/dev/null 2>&1; then
            ucode -e "sleep($((retry - 16 + AX6_JOB_PID % 11)))" 6>&- || return 1
         else
            sleep 0.02 6>&- || return 1
         fi
      fi
   done
   case "$op" in
      begin|recover|arm) ax6_job_upgrade_clear || return 1 ;;
   esac
   read -r boot < /proc/sys/kernel/random/boot_id && [ "${#boot}" -eq 36 ] || return 1
   ax6_job_alive "$AX6_JOB_PID" || return 1
   case "$op" in
      begin|recover) AX6_JOB_START=$AX6_JOB_TICKS ;;
      *) [ "$AX6_JOB_TICKS" = "$AX6_JOB_START" ] || return 1 ;;
   esac
   owner="$AX6_JOB_PID:$AX6_JOB_START"
   phase=idle; intent=absent; resume=0; claimant=-
   [ ! -L "$db" ] && [ ! -L "$tmp" ] && [ ! -d "$tmp" ] || return 1
   if [ -e "$db" ]; then
      [ -f "$db" ] || return 1
      {
         read -r version prior phase intent resume claimant extra tail &&
            [ "$prior" = "$boot" ] && [ -z "$tail" ] || return 1
         case "$version:$extra" in
            ax6-v1:) ;;
            ax6-v2:[0-3]) retries=$extra ;;
            *) return 1 ;;
         esac
         case "$phase" in idle|pending|sending|hold) ;; *) return 1 ;; esac
         case "$resume" in 0|1) ;; *) return 1 ;; esac
         if [ "$phase" = idle ]; then
            [ "$intent" = absent ] && [ "$resume" = 0 ] || return 1
         fi
         case "$intent" in absent) ;; ''|*[!0-9:]*|:*|*:|*:*:* ) return 1 ;; *:*) ;; *) return 1 ;; esac
         if [ "$phase" = sending ]; then
            case "$claimant" in ''|*[!0-9:]*|:*|*:|*:*:*) return 1 ;; *:*) ;; *) return 1 ;; esac
         else
            [ "$claimant" = - ] || return 1
         fi
         # R4 installer authority must never survive a controller change.
         if [ "$resume" = 1 ] && [ "$phase" != sending ]; then abandon=1; fi
         case "$phase" in pending|sending) ;; *) [ "$retries" = 0 ] || return 1 ;; esac
         while read -r pid tick kind marker extra; do
            [ "$ended" = 0 ] && [ -z "$extra" ] || return 1
            if [ "$pid" = end ] && [ -z "$tick$kind$marker" ]; then ended=1; continue; fi
            seen=$((seen + 1))
            [ "$seen" -le 11 ] && ax6_job_valid_class "$kind" || return 1
            case "$tick" in ''|*[!0-9]*) return 1 ;; esac
            case "$marker" in
               '') ;;
               editing) [ "$version" = ax6-v2 ] || return 1 ;;
               *) return 1 ;;
            esac
            child=0
            if [ "$pid:$tick" = "$owner" ]; then
               : # Already checked this PID and start time above.
            elif ax6_job_alive "$pid"; then
               [ "$AX6_JOB_TICKS" = "$tick" ] || child=1
            else
               [ "$?" = 1 ] || return 1
               child=1
            fi
            if [ "$child" = 1 ] && {
               { [ "$op" = begin ] && [ "$kind" = "$AX6_JOB_CLASS" ]; } ||
                  ax6_job_fence "$kind" probe
            }; then
               # No proof a write finished if the owner died mid-rename.
               if [ -n "$marker" ] || [ "$kind" = install ] || [ "$kind" = update ]; then abandon=1; fi
               dirty=1
               continue
            fi
            case "$owners" in *"|$pid:$tick|"*) return 1 ;; esac
            owners="$owners$pid:$tick|"
            if [ "$pid:$tick" = "$owner" ]; then
               [ "$kind" = "$AX6_JOB_CLASS" ] || return 1
               found=1
               case "$op:$marker" in
                  finish:)
                     if [ "${AX6_JOB_ABORT:-0}" = 1 ]; then
                        ax6_job_fence "$kind" probe || return 1
                     fi
                     continue ;;
                  finish:editing) abandon=1; continue ;;
                  arm:) marker=editing ;;
                  changed:editing|cancel:editing) marker='' ;;
                  *) return 1 ;;
               esac
            fi
            case "$kinds" in *"|$kind|"*) return 1 ;; esac
            kinds="$kinds$kind|"
            if [ -n "$marker" ]; then v2=1; fi
            rows="$rows$pid $tick $kind${marker:+ $marker}
"
         done
         [ "$ended" = 1 ] && [ -z "$pid$tick$kind$marker$extra" ] || return 1
      } < "$db"
   fi
   if [ "$phase" = sending ]; then
      [ "$seen" = 0 ] || return 1
      if [ "$op" = ack ]; then
         [ "$owner" = "$claimant" ] || return 1
         phase=$flag; claimant=-
         # Pre-dispatch failures only. Four attempts in all, even if
         # different watcher generations encounter the same transaction.
         if [ "$phase" = pending ]; then
            retries=$((retries + 1))
            if [ "$retries" -ge 4 ]; then phase=hold; fi
         fi
      else
         if ax6_job_alive "${claimant%:*}"; then
            if [ "$AX6_JOB_TICKS" = "${claimant#*:}" ]; then
               [ "$op" = recover ] && return 0
               return 1
            fi
         else
            [ "$?" = 1 ] || return 1
         fi
         # Unknown delivery after a crash. Do not submit a second restart.
         phase=hold; claimant=-; dirty=1
      fi
   elif [ "$op" = ack ]; then
      return 1
   fi
   if [ "$op" != ack ]; then
      ax6_job_token || return 1
      if [ "$phase" = pending ] && [ "$intent" != "$AX6_JOB_STOP" ]; then
         phase=idle; retries=0; dirty=1
      fi
      if [ "$abandon" = 1 ]; then phase=hold; dirty=1; fi
   fi
   case "$op" in
      begin)
         # The new package transaction is external to this registry.
         case "$kinds" in *"|install|"*|*"|update|"*|*"|$AX6_JOB_CLASS|"*) return 1 ;; esac
         case "$AX6_JOB_CLASS" in update|install) return 1 ;; esac
         case "$AX6_JOB_CLASS:$kinds" in
            geo:*"|geoip|"*|geo:*"|geoasn|"*|geo:*"|geosite|"*|geo:*"|ipdb|"*|\
            geoip:*"|geo|"*|geosite:*"|geo|"*|geoasn:*"|geo|"*|ipdb:*"|geo|"*) return 1 ;;
         esac
         AX6_JOB_INITIAL=$phase
         AX6_JOB_EXPECT=$AX6_JOB_STOP
         rows="$rows$AX6_JOB_PID $AX6_JOB_START $AX6_JOB_CLASS
"
         ;;
      arm|changed|cancel|finish)
         [ "$found" = 1 ] || return 1
         if [ "$op" = arm ]; then
            [ "$AX6_JOB_EXPECT" = "$AX6_JOB_STOP" ] || return 1
         elif [ "$op" = finish ] && [ "$flag" = 0 ] && [ "${AX6_JOB_COMMITTED:-0}" = 1 ] &&
              [ "$AX6_JOB_EXPECT" = "$AX6_JOB_STOP" ]; then
            # File published but a later step failed. Do not let a
            # sibling's pending job restart incomplete configuration.
            phase=hold; abandon=1
         elif [ "$flag" = 1 ] && [ "$AX6_JOB_EXPECT" = "$AX6_JOB_STOP" ] &&
            [ "$abandon" = 0 ] &&
            { [ "$phase" != hold ] || [ "$AX6_JOB_INITIAL" = hold ]; }; then
            phase=pending; intent=$AX6_JOB_STOP; retries=0
         fi
         ;;
      recover|ack) ;;
      *) return 1 ;;
   esac
   if [ "$op" = finish ] || [ "$op" = recover ]; then
      if [ -z "$rows" ] && [ "$phase" = pending ] && ax6_job_upgrade_clear; then
         phase=sending; claimant=$owner
      elif [ "$op" = recover ] && [ "$dirty" = 0 ]; then
         return 0
      fi
   fi
   case "$phase" in
      idle) intent=absent; resume=0; retries=0 ;;
      hold) resume=0; retries=0 ;;
   esac
   version=ax6-v1
   if [ "$retries" != 0 ] || [ "$v2" != 0 ]; then version=ax6-v2; next=" $retries"; fi
   printf '%s %s %s %s %s %s%s\n%send\n' "$version" "$boot" "$phase" "$intent" "$resume" "$claimant" "$next" "$rows" > "$tmp" &&
      mv -f "$tmp" "$db" || return 1
   AX6_JOB_PHASE=$phase
   AX6_JOB_INTENT=$intent
   AX6_JOB_ABANDON=$abandon
}

ax6_job_tx() {
   local AX6_JOB_DIR=/var/run/ax6-openclash-jobs
   command -v flock >/dev/null 2>&1 && [ ! -L "$AX6_JOB_DIR" ] || return 1
   if [ ! -d "$AX6_JOB_DIR" ]; then
      mkdir -m 700 "$AX6_JOB_DIR" 2>/dev/null || [ -d "$AX6_JOB_DIR" ] || return 1
   fi
   [ ! -L "$AX6_JOB_DIR" ] && [ ! -L "$AX6_JOB_DIR/lock" ] || return 1
   [ ! -e "$AX6_JOB_DIR/lock" ] || [ -f "$AX6_JOB_DIR/lock" ] || return 1
   if [ "$1" = begin ]; then
      ax6_job_upgrade_clear && ax6_job_fence "$AX6_JOB_CLASS" take || return 1
   fi
   ax6_job_locked "$1" "$2" 6>>"$AX6_JOB_DIR/lock"
}

inc_job_counter() {
   [ "${AX6_JOB_ACTIVE:-0}" = 0 ] || return 1
   AX6_JOB_FENCED=0
   AX6_JOB_COMMITTED=0
   AX6_JOB_ABORT=0
   AX6_JOB_CLASS=${1:-sub}
   ax6_job_valid_class "$AX6_JOB_CLASS" || return 1
   case "$AX6_JOB_CLASS" in update|install) return 1 ;; esac
   ax6_job_self || return 1
   AX6_JOB_PID=$AX6_JOB_SELF
   ax6_job_tx begin 0 || { ax6_job_clear_fence; return 1; }
   AX6_JOB_ACTIVE=1
}

ax6_job_dispatch() {
   local enabled busy expected pid fields doc
   AX6_JOB_RESULT=pending
   enabled=$(uci -q get openclash.config.enable) || return 1
   case "$enabled" in
      0) AX6_JOB_RESULT=idle; return 0 ;;
      1) ;;
      *) return 1 ;;
   esac
   busy=$(unify_ps_prevent) || return 1
   case "$busy" in ''|*[!0-9]*) return 1 ;; 0) ;; *) return 0 ;; esac
   if pid=$(pidof clash 2>/dev/null); then
      case "$pid" in ''|0*|1|*[!0-9]*) return 1 ;; esac
      # An unrelated core with the same name cannot resume a stopped
      # procd instance. The init rechecks the token under its own lock.
      doc=$(ubus -t 2 call service list '{"name":"openclash"}' 2>/dev/null) || return 1
      fields=$(printf '%s\n' "$doc" | jsonfilter \
         -e '@.openclash.instances.openclash.running' \
         -e '@.openclash.instances.openclash.pid' 2>/dev/null) || return 1
      [ "$fields" = "true
$pid" ] || return 1
   elif [ "$?" = 1 ]; then
      # A stopped service is not an implicit request to start it.
      AX6_JOB_RESULT=idle
      return 0
   else
      return 1
   fi
   ax6_job_token || return 1
   if [ "$AX6_JOB_STOP" != "$AX6_JOB_INTENT" ]; then AX6_JOB_RESULT=idle; return 0; fi
   case "$AX6_JOB_STOP" in
      absent) expected=absent ;;
      *) expected="${AX6_JOB_STOP%:*} ${AX6_JOB_STOP#*:}" ;;
   esac
   ax6_job_upgrade_clear || return 1
   AX6_JOB_RESULT=hold
   # An independent plugin install may have replaced the running init.
   # Require the stop-token protocol; this is not an integrity check.
   grep -Fq 'ax6_job_stop_matches || return 1' /etc/init.d/openclash || return 1
   AX6_JOB_STOP_EXPECTED="$expected" /etc/init.d/openclash restart 6>&- >/dev/null 2>&1 || return 1
   AX6_JOB_RESULT=idle
}

dec_job_counter_and_restart() {
   case "${1:-}" in 0|1) ;; *) return 1 ;; esac
   [ "${AX6_JOB_ACTIVE:-0}" = 1 ] && ax6_job_self && [ "$AX6_JOB_SELF" = "$AX6_JOB_PID" ] || return 1
   ax6_job_clear_fence
   ax6_job_tx finish "$1" || return 1
   AX6_JOB_ACTIVE=0
   [ "$AX6_JOB_ABANDON" = 0 ] || return 1
   ax6_job_send
}

ax6_job_send() {
   local rc=0
   [ "$AX6_JOB_PHASE" = sending ] || return 0
   # No shared fd during the procd transaction. A failed or unknown delivery
   # stays on hold until an explicitly new restart request is admitted.
   ax6_job_dispatch || rc=1
   ax6_job_tx ack "$AX6_JOB_RESULT" || return 1
   [ "$AX6_JOB_PHASE" != hold ] || return 1
   return "$rc"
}

# Outside all watcher / job critical sections. There is no long-running
# recovery daemon. A clean registry requires only two builtin reads.
ax6_job_due() {
   local db=/var/run/ax6-openclash-jobs/state head row
   [ -f "$db" ] && [ ! -L "$db" ] || return 1
   {
      IFS= read -r head && IFS= read -r row || return 0
   } < "$db" || return 0
   [ "$row" = end ] || return 0
   case "$head" in "ax6-v1 "*" idle "*|"ax6-v1 "*" hold "*) return 1 ;; *) return 0 ;; esac
}

ax6_job_recover() {
   local AX6_JOB_PID AX6_JOB_START AX6_JOB_PHASE
   [ "${AX6_JOB_ACTIVE:-0}" = 0 ] && ax6_job_self || return 1
   AX6_JOB_PID=$AX6_JOB_SELF
   ax6_job_tx recover 0 || return 1
   [ "$AX6_JOB_PHASE" != hold ] || return 1
   ax6_job_send
}

# Persist ambiguity before replacing an active file. A killed writer at
# that boundary is held for review. A known commit records pending before
# any logging, cleanup or other update, while the worker still owns its row.
ax6_job_swap() {
   [ "${AX6_JOB_ACTIVE:-0}" = 1 ] && ax6_job_self && [ "$AX6_JOB_SELF" = "$AX6_JOB_PID" ] || return 1
   case "$3" in 0|1) ;; *) return 1 ;; esac
   ax6_job_tx arm 0 || return 1
   if ! mv -f "$1" "$2"; then
      ax6_job_tx cancel 0 || return 1
      return 1
   fi
   ax6_job_tx changed "$3" || return 1
   if [ "$3" = 1 ]; then AX6_JOB_COMMITTED=1; fi
   return 0
}

# Prepare a sibling on the destination filesystem. Never remove the old
# file before the replacement is complete, even when /tmp is another mount.
ax6_job_data() {
   local dir=${2%/*} staged
   [ -f "$1" ] && [ ! -L "$1" ] && [ -s "$1" ] && [ -d "$dir" ] &&
      [ ! -d "$2" ] && [ ! -L "$2" ] || return 1
   staged=$(mktemp "$dir/.ax6-data.XXXXXX") || return 1
   # On small-flash devices both names normally live on the same tmpfs.
   # A hard link proves that claim. EXDEV and unsupported links fall
   # back to a verified copy, never mv's cross-device copy and unlink.
   if [ "$dir" = /tmp/etc/openclash ] && ln -f "$1" "$staged" 2>/dev/null; then
      [ -f "$staged" ] && [ ! -L "$staged" ] && [ "$staged" -ef "$1" ] &&
         rm -f "$1" && ax6_job_swap "$staged" "$2" "$3" && return 0
   else
      if [ "$dir" = /tmp/etc/openclash ]; then
         # A failed ln -f may already have removed its destination.
         rm -f "$staged" || return 1
         staged=$(mktemp "$dir/.ax6-data.XXXXXX") || return 1
      fi
      cp -p "$1" "$staged" && cmp -s "$1" "$staged" &&
         ax6_job_swap "$staged" "$2" "$3" && return 0
   fi
   rm -f "$staged"
   return 1
}

ax6_job_exit() {
   local result="$1"
   trap - EXIT
   trap 'result=1' HUP INT TERM
   if [ "${AX6_JOB_ACTIVE:-0}" = 1 ]; then
      [ "$result" = 0 ] || AX6_JOB_ABORT=1
      dec_job_counter_and_restart 0 || result=1
   fi
   exit "$result"
}

ax6_job_begin() {
   inc_job_counter "$1" || return 1
   trap 'ax6_job_exit "$?"' EXIT
   trap 'exit 1' HUP INT TERM
}
'''

def worker(name, s):
    if name == "openclash_ps.sh":
        s = s[:s.index("inc_job_counter() {")]
        return s.replace('JOB_COUNTER_FILE="/tmp/openclash_jobs"\n\n', '') + LIB
    kind = name[len("openclash_"):-3]
    start = 'ax6_job_begin ' + kind + ' || exit 1\n'
    if kind == 'geo':
        start = '''case "$1" in
   geoip|geoasn|geosite|ipdb) ax6_job_begin "$1" || exit 1 ;;
   *) ax6_job_begin geo || exit 1 ;;
esac
'''
    if kind == 'update':
        return Path(__file__).with_name('ax6-openclash-update-entry.sh').read_text()
    s = s[:s.index('set_lock() {')] + start + s[s.index('\ninc_job_counter\n')+len('\ninc_job_counter\n'):]
    s = s.replace('      del_lock\n      exit 0', '      exit 1')
    s = s.replace('      del_lock\n      dec_job_counter_and_restart "$restart"\n', '')
    if kind == 'geo':
        # The init moves canonical data into /tmp on small-flash systems.
        # Do not overwrite the symlink that points there.
        s = s.replace('      mkdir -p /tmp/etc/openclash\n',
                      '      mkdir -p /tmp/etc/openclash || exit 1\n'
                      '      if [ -L "$path" ] || [ ! -e "$path" ]; then path="/tmp$path"; fi\n')
        a = s.index('            case "$type" in\n')
        b = s.index('            LOG_OUT "【$name】Update Successful!',a)
        cleanup = s[a:s.index('            mv "/tmp/$tmpfile"',a)]
        cleanup = cleanup.replace('rm -rf ', 'rm -f ').replace('"\n','" || exit 1\n')
        s = s[:a] + '            ax6_job_data "/tmp/$tmpfile" "$path" 1 || exit 1\n' + cleanup + s[b:]
    elif kind == 'lgbm':
        a = s.index('      rm -rf "/etc/openclash/Model.bin"')
        b = s.index('      LOG_OUT "LightGBM Model Update Successful!',a)
        s = s[:a] + '      ax6_job_data /tmp/Model.bin "$lgbm_path" 1 || exit 1\n' + s[b:]
    elif kind == 'chnroute':
        for version in ('','6'):
            a = s.index(f'      mv /tmp/china_ip{version}_route.list ')
            b = s.index('      fi\n',a)+len('      fi\n')
            s = (s[:a] + s[s.index('      if [ "$china_ip',a):b] +
                 f'      ax6_job_data /tmp/china_ip{version}_route.list "$chnr{version}_path" "$restart" || exit 1\n' + s[b:])
    elif kind == 'core':
        # Run the transaction in the owner, not in a command substitution.
        s = s.replace('rm -rf "$TMP_FILE" >/dev/null 2>&1\n[ "$UPDATE_SUCCESS"',
                      'rm -rf "$TMP_FILE" >/dev/null 2>&1\n'
                      '[ "$ax6_swap_failed" != 1 ] || [ "$UPDATE_SUCCESS" = 1 ] || exit 1\n'
                      '[ "$UPDATE_SUCCESS"')
        a = s.index('               mv_err=$(mv -f "$TMP_FILE"')
        b = s.index('                  LOG_TIP ',a)
        s = (s[:a] + '               ax6_swap_failed=1\n               mv_err="AX6 core transaction failed"\n'
             '               if ax6_job_swap "$TMP_FILE" "$TARGET_CORE_PATH" 1; then\n' + s[b:])
    return s[:s.rindex('\ndec_job_counter_and_restart')] + '\ndec_job_counter_and_restart "$restart" || exit 1\n'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(action, root):
    if action not in ("check", "apply") or not root.is_dir() or root.is_symlink():
        raise ValueError("expected apply|check and isolated OpenClash script directory")
    # The subscription has a separate digest guard. Require its admission
    # and exactly one checked release, never a naked update of the old count.
    sub = root / "openclash.sh"
    if sub.is_symlink() or not sub.is_file():
        raise ValueError("missing subscription worker")
    data = sub.read_text()
    if (data.count('inc_job_counter') != 1 or '\ninc_job_counter || exit 1\n' not in data
            or data.count('dec_job_counter_and_restart') != 1
            or 'dec_job_counter_and_restart "$restart" 889>&- 1000>&- || status=1' not in data):
        raise ValueError("apply and verify subscription guard first")
    pending = {}
    for name, expected in BEFORE.items():
        p = root / name
        if p.is_symlink() or not p.is_file() or p.stat().st_nlink != 1:
            raise ValueError("missing or unreviewed worker " + name)
        raw = p.read_bytes()
        if sha(raw) != AFTER[name]:
            if action != "apply" or sha(raw) != expected:
                raise ValueError("unreviewed OpenClash worker " + name + ' ' + sha(raw))
            raw = worker(name, raw.decode()).encode()
            if sha(raw) != AFTER[name]:
                raise ValueError("generated worker mismatch " + name)
            pending[p] = raw
        subprocess.run(["sh" if name == "openclash_ps.sh" else "bash", "-n"], input=raw, check=True)
    # No live installation. Any I/O failure aborts the build. Refuse partial generations.
    if pending and len(pending) != len(BEFORE):
        raise ValueError("mixed OpenClash worker generations")
    if pending:
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            for p,raw in pending.items():
                out = Path(tmp) / p.name
                out.write_bytes(raw)
                out.chmod(p.stat().st_mode & 0o777)
            for p in pending:
                os.replace(Path(tmp) / p.name,p)
        run('check',root)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: apply|check OPENCLASH_SCRIPT_DIRECTORY")
    try:
        run(sys.argv[1], Path(sys.argv[2]))
    except (ValueError,OSError,subprocess.SubprocessError) as e:
        sys.exit(str(e))
    print("AX6 job registry and six worker entrypoints verified")
