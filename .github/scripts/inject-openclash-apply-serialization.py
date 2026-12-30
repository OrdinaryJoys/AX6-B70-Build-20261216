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
  rebuilding (TUN branch or final block, guarded by ax6_core_reverted), so a
  background apply cannot duplicate rules left by a concurrent reload.
- Do not hold the apply lock during history backup or core startup waits.
- When the startup guard supplies a firewall reload deadline, enforce it at
  the second lock too. This caps lock admission, not actual rule execution.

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
from pathlib import Path

BEGIN = "# AX6 apply serialization v1 begin"
END = "# AX6 apply serialization v1 end"

HELPER = '''# AX6 apply serialization v1 begin
# Serialize firewall mutation sections without holding this lock during
# long core/TUN waits. Callers release procd_lock (fd 1000) and reload lock
# (fd 9) before waiting.
# RT-08: /var/lock/ax6-net-apply.lock is shared with ax6-zerotier-reconcile
# and ax6-openclash-zerotier-bypass (bounded flock, unified net apply lock).
# A marker exported by a caller is not a lock owned by this init script.
ax6_apply_lock_held=0
ax6_apply_lock_acquire()
{
   if ! command -v flock >/dev/null 2>&1; then
      LOG_WARN "AX6 apply lock unavailable: missing flock"
      return 1
   fi
   [ "${ax6_apply_lock_held:-0}" = "1" ] && return 0
   local ax6_apply_lock_file=${AX6_APPLY_LOCK_FILE:-${AX6_NET_APPLY_LOCK_FILE:-/var/lock/ax6-net-apply.lock}}
   local ax6_apply_lock_tries=${AX6_APPLY_LOCK_TRIES:-${AX6_NET_APPLY_LOCK_TRIES:-12}}
   local ax6_apply_lock_try=0
   case "$ax6_apply_lock_tries" in
      ''|*[!0-9]*|0*|????*) LOG_WARN "AX6 apply lock: invalid retry count"; return 1 ;;
   esac
   exec 8>>"$ax6_apply_lock_file" || return 1
   while :; do
      if [ -n "${ax6_fw4_start:-}" ] && ! ax6_fw4_budget_ok; then
         break
      fi
      if flock -n 8; then
         if [ -n "${ax6_fw4_start:-}" ] && ! ax6_fw4_budget_ok; then
            break
         fi
         ax6_apply_lock_held=1
         return 0
      fi
      ax6_apply_lock_try=$((ax6_apply_lock_try + 1))
      if [ "$ax6_apply_lock_try" -ge "$ax6_apply_lock_tries" ]; then
         LOG_WARN "AX6 apply lock timeout after ${ax6_apply_lock_tries} attempts"
         break
      fi
      sleep 1
   done
   exec 8>&-
   return 1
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
ax6_tun_wait_action()
{
   local ax6_effective_state=${AX6_FW_EFFECTIVE_STATE:-/tmp/ax6-openclash-effective.state}
   local ax6_mutex=${AX6_APPLY_LOCK_FILE:-${AX6_NET_APPLY_LOCK_FILE:-/var/lock/ax6-net-apply.lock}}
   ax6_stop_token_changed && return 1
   if [ "$1" = link ] && [ -z "${ax6_worker_tx:-}" ]; then
      local ax6_pid ax6_inc ax6_seen
      ax6_core_read || return 1
      ax6_worker_tx=$ax6_seen
   fi
   # Function redirections keep both locks through ONE mutation only,
   # never through sleep. Use the same fd 8 -> fd 7 order as final apply.
   if [ "$1" = retry ]; then
      local ax6_old_pid ax6_old_inc ax6_new_tx
      ax6_retry_locked 6>>"${IPKG_INSTROOT:-}/var/lock/procd_openclash.lock" || return 1
      # The procd / apply / state descriptors have now all been released.
      ax6_core_wait "$ax6_new_tx" "$ax6_old_pid" "$ax6_old_inc" || return 1
      ax6_worker_tx=$ax6_new_tx
      return 0
   fi
   ax6_tun_wait_locked "$1" 8>>"$ax6_mutex" 7>>"${ax6_effective_state}.lock"
}
ax6_tun_wait_locked()
{
   if ! flock -n 8; then
      # A busy link attempt can be skipped until the next one-second poll.
      [ "$1" = link ] && return 0
      return 1
   fi
   # Verify request, owner, timestamp and payload under fd 7. A pending
   # request needs no rewrite. Recheck the stop token after admission.
   ax6_state_stamp_locked "${AX6_EFFECTIVE_GEN:-}" "" || return 1
   ax6_stop_token_changed && return 1
   case "$1" in
      link) $ip_ link set utun up || : ;; # device may not exist yet
      retry) ax6_submit_retry ;;
      *) return 1 ;;
   esac
}
''' + (Path(__file__).with_name('ax6-procd-transaction.sh')).read_text() + '''# AX6 apply serialization v1 end
'''

HEAD = 'check_core_status()\n{\n   TUN_WAIT=0\n'

TUN = '''      if [ -n "$(pidof clash)" ]; then
         while ( [ -n "$(pidof clash)" ] && [ -n "$(ip -6 rule show |grep 2022)" ] && [ "$CORE_WAIT" -le 10 ] )
'''
TUN_LOCKED = '''      ax6_apply_lock_acquire || return 1
      if ax6_stop_token_changed; then
         LOG_WARN "stop requested during core check; skip firewall restore"
         return 1
      fi
      if [ -n "$(pidof clash)" ]; then
         ax6_clear_effective_state_applied || return $?
         revert_firewall
         ax6_core_reverted=1
         while ( [ -n "$(pidof clash)" ] && [ -n "$(ip -6 rule show |grep 2022)" ] && [ "$CORE_WAIT" -le 10 ] )
'''

FINAL = '   # redirect dns setting after core started, prevent core dns lookup failure\n'
FINAL_LOCKED = '''   ax6_apply_lock_acquire || return 1
   if ax6_stop_token_changed; then
      LOG_WARN "stop requested during core check; skip firewall restore"
      return 1
   fi
   pidof clash >/dev/null 2>&1 || return 1
   if [ "${ax6_core_reverted:-0}" != "1" ]; then
      ax6_clear_effective_state_applied || return $?
      revert_firewall
   fi
   # redirect dns setting after core started, prevent core dns lookup failure
'''

FW = '''      LOG_OUT "【${CUR_RELOAD_NUM}/$MAX_RELOAD】Reload OpenClash Firewall Rules..."
      revert_firewall
      do_run_mode
'''
FW_LOCKED = '''      LOG_OUT "【${CUR_RELOAD_NUM}/$MAX_RELOAD】Reload OpenClash Firewall Rules..."
      ax6_apply_lock_acquire || return $?
      pidof clash >/dev/null 2>&1 || return 1
      do_run_mode
      ax6_clear_effective_state_applied || return $?
      revert_firewall
'''

MAN = '''      LOG_OUT "Manually Reload Firewall Rules..."
      revert_firewall
      do_run_mode
'''
MAN_LOCKED = '''      LOG_OUT "Manually Reload Firewall Rules..."
      ax6_apply_lock_acquire || return $?
      pidof clash >/dev/null 2>&1 || return 1
      do_run_mode
      ax6_clear_effective_state_applied || return $?
      revert_firewall
'''

REV = '''   if pidof clash >/dev/null && [ "$enable" == "1" ] && [ "$1" == "revert" ]; then
      revert_firewall
      revert_dnsmasq
'''
REV_LOCKED = '''   if [ "$1" = "revert" ]; then
      [ "$enable" != 0 ] || return 0
      [ "$enable" = 1 ] && pidof clash >/dev/null 2>&1 || return 1
      ax6_apply_lock_acquire || return $?
      pidof clash >/dev/null 2>&1 || return 1
      ax6_clear_effective_state_applied || return $?
      revert_firewall
      revert_dnsmasq || return $?
'''

START = '      check_core_status "start" &\n'
START_NEW = '''      # service_started launches the checker only after both procd replies.
      ax6_start_expected=$AX6_EFFECTIVE_REQUEST
'''
CHILD = '''      (
         ax6_apply_lock_held=0
         ax6_close_fd_if_open 8
         ax6_close_fd_if_open 1000
         ax6_close_fd_if_open 9
         check_core_status "start" || {
            ax6_result=$?
            LOG_ERROR "AX6 background startup failed or superseded ($ax6_result)"
            exit "$ax6_result"
         }
      ) </dev/null >/dev/null 2>&1 &
'''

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
   ax6_plugin_gate start || exit 1
   ax6_check_stop_token=$(cat ${AX6_STOP_TOKEN_FILE:-/tmp/ax6-openclash-stop.token} 2>/dev/null)
   ax6_apply_lock_release
   enable=$(uci_get_config "enable")
   if [ "${AX6_JOB_STOP_EXPECTED+x}" = x ]; then
      [ "$enable" = 1 ] || exit 1
      if procd_running openclash >/dev/null; then exit 1; fi
   fi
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
   # A failed plugin resume must not disable UCI or recursively stop.
   # The coordinator records an unconfirmed result and saves the snapshot.
   if [ -n "${AX6_PLUGIN_TX:-}" ]; then
      LOG_WARN "AX6 plugin start failed; configuration retained for review"
      ax6_apply_lock_release || :
      exit 1
   fi
   # AX6 stop-intent guard: a concurrent stop while the long start/restore
   # wait is running may kill the core. Never persist enable=0 in that case.
   ax6_now_stop_token=
   [ ! -r ${AX6_STOP_TOKEN_FILE:-/tmp/ax6-openclash-stop.token} ] || read -r ax6_now_stop_token < ${AX6_STOP_TOKEN_FILE:-/tmp/ax6-openclash-stop.token}
   if [ "$ax6_now_stop_token" != "${ax6_check_stop_token:-}" ]; then
      LOG_WARN "stop requested during core check; exit without disabling OpenClash"
      ax6_apply_lock_release
      exit 1
   fi
   # A waiter can outlive a newer request even with an unchanged stop
   # token. Check its identity before persisting any failure action.
   if [ -n "${AX6_EFFECTIVE_REQUEST:-}" ]; then
      if ! ax6_apply_lock_acquire || ax6_stop_token_changed || ! ax6_clear_effective_state_applied; then
         LOG_WARN "AX6 stale or unverified start failure, skipping disable and stop"
         exit 1
      fi
   fi
   uci -q set openclash.config.enable=0
   uci -q commit openclash
   # AX6 RT-03 deadlock guard: release apply/reload/procd locks before invoking stop.
   ax6_apply_lock_release
   ax6_close_fd_if_open 9
   ax6_close_fd_if_open 1000
   stop
   exit 1
}
'''
STOP_HEAD = '''stop_service()
{
   get_config

   LOG_TIP "OpenClash Stoping..."
   LOG_OUT "Step 1: Backup The Current Groups State..."

   {
      /usr/share/openclash/openclash_history_get.sh

      LOG_OUT "Step 2: Delete OpenClash Firewall Rules..."
      revert_firewall
'''
STOP_TAIL = '''
   {
      LOG_OUT "Step 2: Delete OpenClash Firewall Rules..."
      revert_firewall
'''
STOP_HEAD_NEW = '''stop_service()
{
   ax6_plugin_gate stop || exit 1
   # rc.common continues to procd_kill after stop_service returns; restart
   # may also proceed to start. Abort this init process on admission failure.
   local ax6_token=${AX6_STOP_TOKEN_FILE:-/tmp/ax6-openclash-stop.token}
   local ax6_token_tmp
   ax6_token_tmp=$(mktemp "$ax6_token.XXXXXX") || exit 1
   if [ -d "$ax6_token" ] || ! printf '%s %s\\n' "$(date +%s)" "$$" > "$ax6_token_tmp" || ! mv -f "$ax6_token_tmp" "$ax6_token"; then
      rm -f "$ax6_token_tmp"
      LOG_WARN "AX6 stop_service: cannot publish stop intent"
      exit 1
   fi
   if ! command -v flock >/dev/null 2>&1; then
      LOG_WARN "AX6 stop_service: missing flock; cleanup deferred"
      exit 1
   fi
   LOG_TIP "OpenClash Stoping..."
   LOG_OUT "Step 1: Backup The Current Groups State..."
   # This standalone backup takes its own blocking lock. Do not hold fd 8.
   /usr/share/openclash/openclash_history_get.sh >/dev/null 2>&1
   if ! ax6_apply_lock_acquire; then
      LOG_WARN "AX6 stop_service: apply lock not acquired; cleanup deferred"
      exit 1
   fi
   local ax6_fresh_state=1
   get_config
'''

RESTORE_NEW = '''   if [ "$1" = "restore" ]; then
      [ "$enable" != 0 ] || return 0
      if [ "$enable" != 1 ] || ! pidof clash >/dev/null 2>&1; then
         LOG_WARN "AX6 restore: enabled core unavailable or unknown configuration"
         return 1
      fi
      do_run_mode
      # AX6 apply serialization v1: restore may wait for core/TUN for minutes.
      # Record the stop token before releasing the locks; then release
      # procd_lock (fd 1000) and reload lock (fd 9) and keep the caller's
      # synchronous ordering. Mutation sections take the shared apply mutex.
      ax6_check_stop_token=$(cat ${AX6_STOP_TOKEN_FILE:-/tmp/ax6-openclash-stop.token} 2>/dev/null)
      ax6_close_fd_if_open 9
      ax6_close_fd_if_open 1000
      check_core_status restore || return $?
   fi
'''


CORE_EDITS = (
    (r'''   procd_open_instance "openclash"
   procd_set_param env SAFE_PATHS=/usr/share/openclash:/etc/ssl
   procd_append_param env CLASH_AGE_SECRET_KEY="$SECRET_KEY"
   procd_append_param env OIX_TOKEN="$OIX_TOKEN"
   procd_append_param env OIX_PARAMS="$OIX_PARAMS"
   procd_set_param command /bin/sh -c "exec $CLASH -d $CLASH_CONFIG -f \"$CONFIG_FILE\" >> $LOG_FILE 2>&1"
   procd_set_param user "root"
   procd_set_param group "nogroup"
   procd_set_param limits nproc="unlimited" as="unlimited" memlock="unlimited" nofile="1000000 1000000"
   procd_set_param respawn 300 5 3
   procd_set_param stderr 1
   procd_set_param no_new_privs 1
   procd_close_instance
''', r'''   ax6_define_core "$AX6_EFFECTIVE_REQUEST"
'''),
    (r'''      start_run_core

      LOG_OUT "Step 5: Add Cron Rules, Start Daemons..."
''', r'''      start_run_core || exit 1

      LOG_OUT "Step 5: Add Cron Rules, Start Daemons..."
'''),
    ('''         CORE_HTTP_CODE=$(curl -m 5''', '''         ax6_stop_token_changed && return 1
         CORE_HTTP_CODE=$(curl --max-time 5'''),
    (r'''restart()
{
   echo "OpenClash Restart..."
''', r'''restart()
{
   ax6_plugin_gate restart || return 1
   # procd.sh only logs failures acquiring the service lock.
   flock -n 1000 || return 1
   ax6_job_stop_matches || return 1
   if [ "${AX6_JOB_STOP_EXPECTED+x}" = x ]; then
      [ "$(uci_get_config enable)" = 1 ] || return 1
   fi
   echo "OpenClash Restart..."
'''),
    ('''service_started()
{
   procd_open_service "openclash-watchdog" "$initscript"
   procd_open_instance "openclash-watchdog"
   procd_set_param command "/usr/share/openclash/openclash_watchdog.sh"
   procd_close_instance
   procd_close_service "set"
''', '''service_started()
{
   # rc.common calls this even after a failed service set. A positive
   # readback for this request is required before launching any child.
   ax6_core_wait "$ax6_start_expected" "" "" || return 1
   ax6_worker_tx=$ax6_start_expected
   (
      ubus() { command ubus -t 2 "$@" || exit 1; }
      procd_open_service "openclash-watchdog" "$initscript" || exit 1
      procd_open_instance "openclash-watchdog" || exit 1
      procd_set_param env AX6_WD_TX="$ax6_start_expected" || exit 1
      procd_set_param command "/usr/share/openclash/openclash_watchdog.sh" || exit 1
      procd_close_instance || exit 1
      procd_close_service "set"
   ) || return 1
   ax6_watchdog_wait "$ax6_start_expected" || return 1
   ax6_core_read && [ "$ax6_seen" = "$ax6_start_expected" ] || return 1
   ax6_stop_token_changed && return 1
''' + CHILD + '''      if [ -n "${AX6_PLUGIN_TX:-}" ]; then
         ax6_job_confirm || return 1
      fi
'''),
    ('''         $ip_ link set utun up
         let TUN_WAIT++
''', '''         ax6_tun_wait_action link || return 1
         let TUN_WAIT++
'''),
    ('''            start_run_core
            let TUN_RESTART++
            sleep 300
''', '''            ax6_tun_wait_action retry || return 1
            let TUN_RESTART++
            ax6_retry_route_wait || return 1
'''),
    ('''      LOG_OUT "Step 4: Restart Dnsmasq..."
      revert_dnsmasq
''', '''      LOG_OUT "Step 4: Restart Dnsmasq..."
      revert_dnsmasq || {
         ax6_dns_rc=$?
         [ "${ax6_stop_state_rc:-0}" -ne 0 ] || ax6_stop_state_rc=$ax6_dns_rc
         LOG_WARN "AX6 stop: DNS restoration failed, completing cleanup"
      }
'''),
    ('''do_run_mode()
{
   en_mode=$(uci_get_config "en_mode")
''', '''do_run_mode()
{
   # State preparation has already read this option. Use exactly the
   # published mode even if UCI changes while waiting for the apply lock.
   en_mode=${AX6_EFFECTIVE_PAYLOAD%%'
'*}
   en_mode=${en_mode#en_mode=}
   en_mode_tun=
   case "$en_mode" in
      fake-ip|redir-host|fake-ip-tun|redir-host-tun|fake-ip-mix|redir-host-mix) ;;
      *) LOG_ERROR "AX6 cannot apply an unknown proxy mode"; exit 1 ;;
   esac
'''),
    ('''         if [ "$ipv6_enable" = "1" ] && { [ "$ipv6_mode" -eq 2 ] || [ "$ipv6_mode" -eq 3 ]; }; then
            ip -6 route add default dev utun table "$PROXY_ROUTE_TABLE"
            ip -6 rule add fwmark "$PROXY_FWMARK" table "$PROXY_ROUTE_TABLE" pref 1888
            # the router's own fake-ip6 packets need a route before the output marking, forwarded packets still use the main table
            if [ "$fake_ip_range6_enable" = "1" ] && { [ "$router_self_proxy" = "1" ] || ([ "$enable_redirect_dns" != "2" ] && [ "$en_mode" = "fake-ip" ]); }; then
               ip -6 rule add iif lo to "$fakeip_range6" lookup "$PROXY_ROUTE_TABLE" pref 1887
            fi
         fi
         if [ -n "$en_mode_tun" ]; then
            ip route add default dev utun table "$PROXY_ROUTE_TABLE"
            ip rule add fwmark "$PROXY_FWMARK" table "$PROXY_ROUTE_TABLE" pref 1888
            proxy_throw_route_add "$fakeip_range"
         fi
''', '''         ax6_reload_reassert_tun_policy || return $?
'''),
    ('''   # redirect dns setting after core started, prevent core dns lookup failure
   if [ "$1" == "start" ]; then
      change_dnsmasq "$enable_redirect_dns"
      ax6_proxy_apply_firewall || return $?
      LOG_TIP "OpenClash Start Successful!"
   else
      ax6_proxy_apply_firewall || return $?
      LOG_TIP "Firewall Reload Successful!"
   fi

   write_run_quick
''', '''   # redirect dns setting after core started, prevent core dns lookup failure
   local ax6_defer_stamp=1 ax6_dns_rc ax6_success
   # The subscription downloader undoes DNS as well as firewall state
   # before a direct download. Restore both on every completion path.
   change_dnsmasq "$enable_redirect_dns" || {
      ax6_dns_rc=$?
      LOG_ERROR "AX6 DNS update failed ($ax6_dns_rc)"
      return "$ax6_dns_rc"
   }
   if [ "$1" = "start" ]; then
      ax6_proxy_apply_firewall || return $?
      ax6_success="OpenClash Start Successful!"
   else
      ax6_proxy_apply_firewall || return $?
      ax6_success="Firewall Reload Successful!"
   fi
   if ax6_stop_token_changed || ! pidof clash >/dev/null 2>&1; then
      LOG_WARN "AX6 startup or restore cancelled before confirmation"
      return 1
   fi
   ax6_mark_effective_state_applied || return $?
   LOG_TIP "$ax6_success"
   write_run_quick || LOG_WARN "AX6 quick start metadata unavailable"
   return 0
'''),
    ('''   echo "OpenClash Already Start!"
''', '''   echo "OpenClash startup requested, awaiting core and firewall checks."
'''),
    ('''   LOG_ERROR "Config Not Found"
   exit 0
''', '''   LOG_ERROR "Config Not Found"
   exit 1
'''),
    ('''cp "$RAW_CONFIG_FILE" "$TMP_CONFIG_FILE"
''', '''cp "$RAW_CONFIG_FILE" "$TMP_CONFIG_FILE" || {
   LOG_ERROR "AX6 cannot stage core configuration"
   exit 1
}
'''),
    ('''      mv "$TMP_CONFIG_FILE" "$CONFIG_FILE"
      rm -rf "$TMP_CONFIG_FILE"
''', '''      mv "$TMP_CONFIG_FILE" "$CONFIG_FILE" || {
         LOG_ERROR "AX6 cannot install core configuration"
         exit 1
      }
      rm -rf "$TMP_CONFIG_FILE"
'''),
    ('''change_dnsmasq() {
   if ! /etc/init.d/dnsmasq enabled; then
      return
   fi
''', '''change_dnsmasq() {
   if ! /etc/init.d/dnsmasq enabled; then
      return 0
   fi
'''),
    ('''   uci -q commit openclash
   uci -q commit dhcp
   /etc/init.d/dnsmasq restart
''', '''   uci -q commit openclash || return $?
   uci -q commit dhcp || return $?
   /etc/init.d/dnsmasq restart
'''),
    ('''      uci -q set openclash.config.dnsmasq_cachesize="$(uci -q get dhcp.@dnsmasq[0].cachesize)"
''', '''      if [ "$(uci_get_config "cachesize_dns")" != 1 ]; then
         uci -q set openclash.config.dnsmasq_cachesize="$(uci -q get dhcp.@dnsmasq[0].cachesize)" || return $?
      fi
'''),
    ('''      uci -q set openclash.config.dnsmasq_filter_aaaa="$(uci -q get dhcp.@dnsmasq[0].filter_aaaa)"
''', '''      if [ "$(uci_get_config "filter_aaaa_dns")" != 1 ]; then
         uci -q set openclash.config.dnsmasq_filter_aaaa="$(uci -q get dhcp.@dnsmasq[0].filter_aaaa)" || return $?
      fi
'''),
    ('''      uci -q add_list dhcp.@dnsmasq[0].server=127.0.0.1#"$dns_port"
      uci -q delete dhcp.@dnsmasq[0].resolvfile
      uci -q set dhcp.@dnsmasq[0].noresolv=1
      uci -q set dhcp.@dnsmasq[0].localuse=1
      uci -q set openclash.config.redirect_dns=1
''', '''      uci -q add_list dhcp.@dnsmasq[0].server=127.0.0.1#"$dns_port" || return $?
      uci -q delete dhcp.@dnsmasq[0].resolvfile
      uci -q set dhcp.@dnsmasq[0].noresolv=1 || return $?
      uci -q set dhcp.@dnsmasq[0].localuse=1 || return $?
      uci -q set openclash.config.redirect_dns=1 || return $?
'''),
)


def die(msg):
    sys.stderr.write(msg + "\n")
    raise SystemExit(2)


ABORT = 'return 1 # AX6 checker cannot disable or stop a successor'


def check(text):
    checker = text.split(HEAD, 1)[-1].split("\n}", 1)[0]
    if checker.count(ABORT) != 4 or 'start_fail' in checker or 'sleep 300' in checker:
        die('inject-apply-lock: unsafe startup failure path')
    # The mode comes from get_config's published snapshot, which is valid
    # only for these call sites. A new upstream caller needs explicit review.
    if text.count("      do_run_mode\n") != 4:
        die("inject-apply-lock: unexpected run mode caller")
    for name, count in (("start_service", 1), ("reload_service", 3)):
        header = name + "()\n{\n"
        if text.count(header) != 1:
            die("inject-apply-lock: unexpected run mode caller header")
        body = text.split(header, 1)[1].split("\n}", 1)[0]
        if body.count("   get_config\n") != 1 or body.split("   get_config\n", 1)[1].count("      do_run_mode\n") != count:
            die("inject-apply-lock: run mode used outside published configuration")
    for old, new in CORE_EDITS:
        if text.count(new) != 1 or old in text:
            die("inject-apply-lock: core result guard missing/drifted (%r)" % old.splitlines()[0])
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
    if text.count(STOP_TAIL) != 1:
        die("inject-apply-lock: stop cleanup anchor missing/duplicated")
    if text.count('${AX6_STOP_TOKEN_FILE:-/tmp/ax6-openclash-stop.token}') < 5:
        die("inject-apply-lock: stop token references missing")
    for old in (FW, MAN, REV, START, RESTORE, START_FAIL, STOP_HEAD):
        if text.count(old):
            die("inject-apply-lock: unpatched anchor still present")
    return 0


def apply(text):
    if BEGIN in text:
        check(text)
        return text
    for old in (HEAD, TUN, FINAL, FW, MAN, REV, START, RESTORE, START_SERVICE_HEAD, START_FAIL, STOP_HEAD):
        if text.count(old) != 1:
            die("inject-apply-lock: anchor missing/ambiguous (%r)" % old.splitlines()[0])
    head_new = HELPER + HEAD.replace('   TUN_WAIT=0\n', '   TUN_WAIT=0\n   ax6_core_reverted=0\n   [ "${ax6_check_stop_token+x}" = x ] || ax6_check_stop_token=$(cat ${AX6_STOP_TOKEN_FILE:-/tmp/ax6-openclash-stop.token} 2>/dev/null)\n')
    out = text.replace(HEAD, head_new, 1)
    out = out.replace(TUN, TUN_LOCKED, 1)
    out = out.replace(FINAL, FINAL_LOCKED, 1)
    out = out.replace(FW, FW_LOCKED, 1)
    out = out.replace(MAN, MAN_LOCKED, 1)
    out = out.replace(REV, REV_LOCKED, 1)
    out = out.replace(START, START_NEW, 1)
    out = out.replace(RESTORE, RESTORE_NEW, 1)
    out = out.replace(START_SERVICE_HEAD, START_SERVICE_LOCKED, 1)
    out = out.replace(START_FAIL, START_FAIL_NEW, 1)
    out = out.replace(STOP_HEAD, STOP_HEAD_NEW + STOP_TAIL, 1)
    for old, new in CORE_EDITS:
        if out.count(old) != 1:
            die("inject-apply-lock: core result anchor missing/ambiguous (%r)" % old.splitlines()[0])
        out = out.replace(old, new, 1)
    prefix, tail = out.split(HEAD, 1)
    checker, suffix = tail.split("\n}", 1)
    if checker.count("start_fail\n") != 4:
        die("inject-apply-lock: checker failure call drift")
    checker = checker.replace("start_fail\n", ABORT + "\n")
    out = prefix + HEAD + checker + "\n}" + suffix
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
