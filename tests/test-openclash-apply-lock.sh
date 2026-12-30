#!/bin/sh
# B81 A-01/E-01: apply serialization injector + flock behavior tests.
# Covers structural anchors, fail-closed drift checks, idempotence, and a
# real two-process lock contention/timeout/release test when flock exists.

set -eu

ROOT=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
INJ="$ROOT/.github/scripts/inject-openclash-apply-serialization.py"
TMP=$(mktemp -d "${TMPDIR:-/tmp}/openclash-apply-lock.XXXXXX")
cleanup_test() {
	status=$?
	trap - EXIT HUP INT TERM
	rm -rf "$TMP"
	exit "$status"
}
trap cleanup_test EXIT HUP INT TERM

cat > "$TMP/init" <<'FIXTURE'
#!/bin/sh
do_run_mode()
{
   en_mode=$(uci_get_config "en_mode")
}
start_fail()
{
   uci -q set openclash.config.enable=0
   uci -q commit openclash
   stop
   exit 0
}
check_core_status()
{
   TUN_WAIT=0
         $ip_ link set utun up
         let TUN_WAIT++
            start_run_core
            let TUN_RESTART++
            sleep 300
   if false; then
         CORE_HTTP_CODE=$(curl -m 5 example.invalid)
      start_fail
      start_fail
      start_fail
      start_fail
   fi

      if [ -n "$(pidof clash)" ]; then
         while ( [ -n "$(pidof clash)" ] && [ -n "$(ip -6 rule show |grep 2022)" ] && [ "$CORE_WAIT" -le 10 ] )
         do
            :
         done
         if [ "$ipv6_enable" = "1" ] && { [ "$ipv6_mode" -eq 2 ] || [ "$ipv6_mode" -eq 3 ]; }; then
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
      fi
   # redirect dns setting after core started, prevent core dns lookup failure
   if [ "$1" == "start" ]; then
      change_dnsmasq "$enable_redirect_dns"
      ax6_proxy_apply_firewall || return $?
      LOG_TIP "OpenClash Start Successful!"
   else
      ax6_proxy_apply_firewall || return $?
      LOG_TIP "Firewall Reload Successful!"
   fi

   write_run_quick
}
config_choose()
{
   LOG_ERROR "Config Not Found"
   exit 0
}
config_check()
{
cp "$RAW_CONFIG_FILE" "$TMP_CONFIG_FILE"
}
start_run_core()
{
      mv "$TMP_CONFIG_FILE" "$CONFIG_FILE"
      rm -rf "$TMP_CONFIG_FILE"
   procd_open_instance "openclash"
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
}
change_dnsmasq() {
   if ! /etc/init.d/dnsmasq enabled; then
      return
   fi
      uci -q add_list dhcp.@dnsmasq[0].server=127.0.0.1#"$dns_port"
      uci -q delete dhcp.@dnsmasq[0].resolvfile
      uci -q set dhcp.@dnsmasq[0].noresolv=1
      uci -q set dhcp.@dnsmasq[0].localuse=1
      uci -q set openclash.config.redirect_dns=1
      uci -q set openclash.config.dnsmasq_cachesize="$(uci -q get dhcp.@dnsmasq[0].cachesize)"
      uci -q set openclash.config.dnsmasq_filter_aaaa="$(uci -q get dhcp.@dnsmasq[0].filter_aaaa)"
   uci -q commit openclash
   uci -q commit dhcp
   /etc/init.d/dnsmasq restart
}
start_service()
{
   enable=$(uci_get_config "enable")
      get_config
      do_run_mode
      start_run_core

      LOG_OUT "Step 5: Add Cron Rules, Start Daemons..."
      check_core_status "start" &
   echo "OpenClash Already Start!"
}
stop_service()
{
   get_config

   LOG_TIP "OpenClash Stoping..."
   LOG_OUT "Step 1: Backup The Current Groups State..."

   {
      /usr/share/openclash/openclash_history_get.sh

      LOG_OUT "Step 2: Delete OpenClash Firewall Rules..."
      revert_firewall
      remove_include
      LOG_OUT "Step 4: Restart Dnsmasq..."
      revert_dnsmasq
   } >/dev/null 2>&1
}
reload_service()
{
   get_config
   if pidof clash >/dev/null && [ "$enable" == "1" ] && [ "$1" == "firewall" ]; then
      LOG_OUT "【${CUR_RELOAD_NUM}/$MAX_RELOAD】Reload OpenClash Firewall Rules..."
      revert_firewall
      do_run_mode
   fi
   if pidof clash >/dev/null && [ "$enable" == "1" ] && [ "$1" == "manual" ]; then
      LOG_OUT "Manually Reload Firewall Rules..."
      revert_firewall
      do_run_mode
   fi
   if pidof clash >/dev/null && [ "$enable" == "1" ] && [ "$1" == "revert" ]; then
      revert_firewall
      revert_dnsmasq
   fi
   if pidof clash >/dev/null && [ "$enable" == "1" ] && [ "$1" == "restore" ]; then
      do_run_mode
      # used for config subscribe, not background for avoiding system unready
      check_core_status
   fi
} >/dev/null 2>&1
service_started()
{
   procd_open_service "openclash-watchdog" "$initscript"
   procd_open_instance "openclash-watchdog"
   procd_set_param command "/usr/share/openclash/openclash_watchdog.sh"
   procd_close_instance
   procd_close_service "set"
}
restart()
{
   echo "OpenClash Restart..."
}
FIXTURE

cp "$TMP/init" "$TMP/target"
chmod 755 "$TMP/target"
python3 "$INJ" apply "$TMP/target" >/dev/null
[ -x "$TMP/target" ] || { echo 'apply changed target mode' >&2; exit 1; }
python3 "$INJ" check "$TMP/target" >/dev/null
sh -n "$TMP/target"
sh -c '
  . "$0"
  uci_get_config() { echo redir-host; }
  AX6_EFFECTIVE_PAYLOAD="en_mode=fake-ip-tun
ipv6_enable=1"
  en_mode_tun=2
  do_run_mode
  test "$en_mode" = fake-ip-tun && test -z "$en_mode_tun"
' "$TMP/target"

# Structurally required transformations.
grep -Fq 'ax6_apply_lock_acquire()' "$TMP/target"
grep -Fq 'AX6_NET_APPLY_LOCK_FILE' "$TMP/target"
grep -Fq '/var/lock/ax6-net-apply.lock' "$TMP/target"
test "$(grep -Fc 'ax6_apply_lock_acquire || return' "$TMP/target")" -ge 5
grep -Fq 'if ! ax6_apply_lock_acquire; then' "$TMP/target"
grep -Fq 'check_core_status "start" || {' "$TMP/target"
grep -Fq '   ax6_close_fd_if_open 9' "$TMP/target"
grep -Fq '   ax6_close_fd_if_open 1000' "$TMP/target"
grep -Fq 'ax6_close_fd_if_open()' "$TMP/target"
grep -Fq '   ax6_apply_lock_release' "$TMP/target"
grep -Fq 'stop requested during core check' "$TMP/target"
grep -Fq 'ax6_now_stop_token' "$TMP/target"
grep -Fq 'ax6_stop_token_changed()' "$TMP/target"
grep -Fq 'AX6_STOP_TOKEN_FILE' "$TMP/target"
test "$(grep -Fc 'ax6_apply_lock_release()' "$TMP/target")" -eq 1
if grep -Fq '( exec 9>&- 1000>&-; check_core_status ) &' "$TMP/target"; then
	echo 'background restore unexpectedly present' >&2
	exit 1
fi
grep -Fq '   ax6_core_reverted=0' "$TMP/target"
grep -Fq '         ax6_core_reverted=1' "$TMP/target"
grep -Fq 'if [ "${ax6_core_reverted:-0}" != "1" ]; then' "$TMP/target"
grep -Fq '         ax6_reload_reassert_tun_policy || return $?' "$TMP/target"
test "$(grep -Fc '         revert_firewall' "$TMP/target")" -eq 1
# TUN mutations and final apply are inside the revert-before-apply design.
test "$(grep -Fc 'ax6_apply_lock_acquire || return 1' "$TMP/target")" -eq 2

# Idempotent apply is byte-identical; drift is rejected.
test -s "$TMP/target"
cp "$TMP/target" "$TMP/first-pass"
python3 "$INJ" apply "$TMP/target" >/dev/null
cmp -s "$TMP/first-pass" "$TMP/target"

sed '/ax6_apply_lock_acquire || return \$?/d' "$TMP/target" > "$TMP/drift"
if python3 "$INJ" check "$TMP/drift" >/dev/null 2>&1; then
	echo "apply-lock drift unexpectedly passed check" >&2
	exit 1
fi

# Exercise the injected stop with no real service, history or procd commands.
# rc.common ignores a returned stop_service error and proceeds to procd_kill.
sed 's@/usr/share/openclash/openclash_history_get.sh@backup_history@g' "$TMP/target" > "$TMP/stop-fixture"
cat > "$TMP/stop-test" <<'SH'
. "$1"
record() { echo "$1" >> "$LOG"; }
LOG_WARN() { record warning; }
LOG_TIP() { :; }
LOG_OUT() { :; }
backup_history() { record history; }
get_config() { record config; }
revert_firewall() { record firewall; }
remove_include() { record include; }
revert_dnsmasq() { record dns; return "${dns_failure:-0}"; }
case "$2" in
  no-flock) PATH="$3" ;;
  no-token) mktemp() { return 1; } ;;
  busy) flock() { return 1; } ;;
  free) flock() { return 0; } ;;
  dns-error) flock() { return 0; }; dns_failure=27 ;;
  both-errors) flock() { return 0; }; dns_failure=27; ax6_stop_state_rc=17 ;;
esac
stop_service
record kill
exit "${ax6_stop_state_rc:-0}"
SH
mkdir "$TMP/no-flock"
for cmd in mktemp mv date rm; do
	ln -s "$(command -v "$cmd")" "$TMP/no-flock/$cmd"
done
for mode in no-flock no-token busy free dns-error both-errors; do
	status=0
	printf 'before\n' > "$TMP/intent-$mode"
	: > "$TMP/$mode.log"
	AX6_STOP_TOKEN_FILE="$TMP/intent-$mode" AX6_APPLY_LOCK_FILE="$TMP/stop.lock" \
		AX6_APPLY_LOCK_TRIES=1 ax6_apply_lock_held=1 LOG="$TMP/$mode.log" \
		sh "$TMP/stop-test" "$TMP/stop-fixture" "$mode" "$TMP/no-flock" || status=$?
	test -s "$TMP/intent-$mode"
	if [ "$mode" = no-token ]; then
		test "$status" -eq 1
		grep -Fxq before "$TMP/intent-$mode"
		test ! -s "$TMP/$mode.log"
		continue
	fi
	grep -Eq '^[0-9]+ [0-9]+$' "$TMP/intent-$mode"
	case "$mode" in
	  dns-error|both-errors)
		if [ "$mode" = dns-error ]; then test "$status" -eq 27; else test "$status" -eq 17; fi
		test "$(tr '\n' ' ' < "$TMP/$mode.log")" = "history config firewall include dns warning kill "
		;;
	  free)
		test "$status" -eq 0
		test "$(tr '\n' ' ' < "$TMP/$mode.log")" = "history config firewall include dns kill "
		;;
	  *)
		test "$status" -eq 1
		grep -Fxq warning "$TMP/$mode.log"
		if grep -Eq '^(config|firewall|include|dns|kill)$' "$TMP/$mode.log"; then
			echo "stop mutated state without lock ($mode)" >&2
			exit 1
		fi
		;;
	esac
done
AX6_APPLY_LOCK_FILE="$TMP/absent.lock" sh -c '
  LOG_WARN() { :; }
  . "$0"
  PATH="$1"
  if ax6_apply_lock_acquire; then exit 1; fi
  test "$ax6_apply_lock_held" = 0
' "$TMP/target" "$TMP/no-flock"

# Stop-intent guard: differing token must skip uci enable=0 / stop; same token proceeds.
TOK="$TMP/stop.token"
: > "$TMP/tok-log"
printf 'old-token\n' > "$TOK"
status=0
AX6_STOP_TOKEN_FILE="$TOK" sh -c '
  LOG_WARN() { :; }
  . "$0"
  ax6_check_stop_token=old-token
  logfile=$2
  printf "new-token\n" > "$1"
  uci() { echo "UCI $*" >> "$logfile"; }
  stop() { echo STOP >> "$logfile"; }
  start_fail
' "$TMP/target" "$TOK" "$TMP/tok-log" > "$TMP/tok-out" 2>&1 || status=$?
test "$status" -eq 1
test ! -s "$TMP/tok-log"
printf 'same-token\n' > "$TOK"
status=0
AX6_STOP_TOKEN_FILE="$TOK" sh -c '
  LOG_WARN() { :; }
  . "$0"
  ax6_check_stop_token=same-token
  logfile=$2
  uci() { echo "UCI $*" >> "$logfile"; }
  stop() { echo STOP >> "$logfile"; }
  start_fail
' "$TMP/target" "$TOK" "$TMP/tok-log2" > /dev/null 2>&1 || status=$?
test "$status" -eq 1
grep -Fq 'UCI -q set openclash.config.enable=0' "$TMP/tok-log2"
grep -Fq 'STOP' "$TMP/tok-log2"

# A superseded request must not persist enable=0 or stop the new instance.
status=0
AX6_STOP_TOKEN_FILE="$TOK" AX6_EFFECTIVE_REQUEST=old sh -c '
  LOG_WARN() { :; }
  . "$0"
  ax6_check_stop_token=same-token
  ax6_apply_lock_acquire() { echo LOCK; }
  ax6_clear_effective_state_applied() { echo CLEAR; return 1; }
  uci() { echo UCI; }
  stop() { echo STOP; }
  start_fail
' "$TMP/target" > "$TMP/stale-result" || status=$?
test "$status" -eq 1
test "$(tr '\n' ' ' < "$TMP/stale-result")" = "LOCK CLEAR "

# Exercise the injected DNS leaf using the local fixture and inert commands.
sed 's@/etc/init.d/dnsmasq@service_dns@g' "$TMP/target" > "$TMP/dns-fixture"
for failure in disabled server noresolv commit restart healthy; do
	status=0
	sh -c '
	  . "$0"
	  failure=$1
	  service_dns() {
	    case "$1:$failure" in
	      enabled:disabled) return 1 ;;
	      restart:restart) return 34 ;;
	      restart:*) echo restart ;;
	    esac
	  }
	  uci_get_config() { echo 1; }
	  uci() {
	    case "$*:$failure" in
	      *"add_list "*:server) return 31 ;;
	      *noresolv=1:noresolv) return 32 ;;
	      *"commit dhcp":commit) return 33 ;;
	      *dnsmasq_cachesize*|*dnsmasq_filter_aaaa*) echo OVERWROTE ;;
	    esac
	  }
	  change_dnsmasq 1
	' "$TMP/dns-fixture" "$failure" > "$TMP/dns-result" || status=$?
	case "$failure" in
	  disabled) test "$status" -eq 0 ;;
	  server) test "$status" -eq 31 ;;
	  noresolv) test "$status" -eq 32 ;;
	  commit) test "$status" -eq 33 ;;
	  restart) test "$status" -eq 34 ;;
	  healthy) test "$status" -eq 0; test "$(cat "$TMP/dns-result")" = restart; continue ;;
	esac
	test ! -s "$TMP/dns-result"
done

# Real flock contention/timeout/release. Linux CI has flock; macOS may not.
if ! command -v flock >/dev/null 2>&1; then
	echo 'test-openclash-apply-lock: SKIP flock behavior (flock unavailable)'
	exit 0
fi
# release must not permanently redirect this shell's stderr (R2A-01).
AX6_APPLY_LOCK_FILE="$TMP/apply2.lock" sh -c '
  LOG_WARN() { :; }
  . "$0"
  ax6_apply_lock_acquire || exit 1
  ax6_apply_lock_release || exit 1
  echo LEAK >&2
' "$TMP/target" 2> "$TMP/stderr-after-release"
grep -Fq LEAK "$TMP/stderr-after-release"
sed -n '/^# AX6 apply serialization v1 begin$/,/^# AX6 apply serialization v1 end$/p' "$TMP/target" > "$TMP/helper.sh"
cat > "$TMP/try.sh" <<'SH'
#!/bin/sh
LOG_WARN() { printf 'WARN %s\n' "$*"; }
. "$1"
ax6_apply_lock_acquire
rc=$?
printf 'RC %s\n' "$rc"
exit "$rc"
SH
LOCK="$TMP/apply.lock"
( exec 7>>"$LOCK"; flock -n 7 || exit 1; sleep 3 ) &
holder=$!
# Give the holder a moment to acquire.
sleep 1
if AX6_APPLY_LOCK_FILE="$LOCK" AX6_APPLY_LOCK_TRIES=1 sh "$TMP/try.sh" "$TMP/helper.sh" > "$TMP/busy.out" 2>&1; then
	echo "apply lock acquired while held" >&2
	exit 1
fi
grep -Fq 'RC 1' "$TMP/busy.out"
grep -Fq 'apply lock timeout' "$TMP/busy.out"
wait "$holder"
AX6_APPLY_LOCK_FILE="$LOCK" AX6_APPLY_LOCK_TRIES=1 sh "$TMP/try.sh" "$TMP/helper.sh" > "$TMP/free.out" 2>&1
grep -Fq 'RC 0' "$TMP/free.out"
# Same process re-entry is a no-op (does not try to re-lock fd 8).
cat > "$TMP/reentry.sh" <<'SH'
#!/bin/sh
LOG_WARN() { printf 'WARN %s\n' "$*"; }
. "$1"
AX6_APPLY_LOCK_FILE="$2"
ax6_apply_lock_acquire || exit 3
ax6_apply_lock_acquire || exit 4
echo REENTRY_OK
SH
sh "$TMP/reentry.sh" "$TMP/helper.sh" "$LOCK" > "$TMP/reentry.out"
grep -Fxq REENTRY_OK "$TMP/reentry.out"

echo 'test-openclash-apply-lock: PASS'
