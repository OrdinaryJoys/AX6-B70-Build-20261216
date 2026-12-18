#!/bin/sh
# B81 A-01/E-01: apply serialization injector + flock behavior tests.
# Covers structural anchors, fail-closed drift checks, idempotence, and a
# real two-process lock contention/timeout/release test when flock exists.

set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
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

      if [ -n "$(pidof clash)" ]; then
         while ( [ -n "$(pidof clash)" ] && [ -n "$(ip -6 rule show |grep 2022)" ] && [ "$CORE_WAIT" -le 10 ] )
         do
            :
         done
      fi
   # redirect dns setting after core started, prevent core dns lookup failure
   if [ "$1" == "start" ]; then
      :
   fi
}
start_service()
{
   enable=$(uci_get_config "enable")
      check_core_status "start" &
}
stop_service()
{
   get_config
   {
      LOG_OUT "Step 2: Delete OpenClash Firewall Rules..."
      revert_firewall
   } >/dev/null 2>&1
}
reload_service()
{
   if pidof clash >/dev/null && [ "$enable" == "1" ] && [ "$1" == "firewall" ]; then
      LOG_OUT "【${CUR_RELOAD_NUM}/$MAX_RELOAD】Reload OpenClash Firewall Rules..."
      revert_firewall
   fi
   if pidof clash >/dev/null && [ "$enable" == "1" ] && [ "$1" == "manual" ]; then
      LOG_OUT "Manually Reload Firewall Rules..."
      revert_firewall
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
FIXTURE

cp "$TMP/init" "$TMP/target"
chmod 755 "$TMP/target"
python3 "$INJ" apply "$TMP/target" >/dev/null
[ -x "$TMP/target" ] || { echo 'apply changed target mode' >&2; exit 1; }
python3 "$INJ" check "$TMP/target" >/dev/null
sh -n "$TMP/target"

# Structurally required transformations.
grep -Fq 'ax6_apply_lock_acquire()' "$TMP/target"
grep -Fq 'AX6_NET_APPLY_LOCK_FILE' "$TMP/target"
grep -Fq '/var/lock/ax6-net-apply.lock' "$TMP/target"
test "$(grep -Fc 'ax6_apply_lock_acquire || return' "$TMP/target")" -ge 5
grep -Fq 'if ! ax6_apply_lock_acquire; then' "$TMP/target"
grep -Fq '( ax6_apply_lock_held=0; ax6_close_fd_if_open 8; ax6_close_fd_if_open 1000; check_core_status "start" ) &' "$TMP/target"
grep -Fq '   ax6_close_fd_if_open 9' "$TMP/target"
grep -Fq '   ax6_close_fd_if_open 1000' "$TMP/target"
grep -Fq 'ax6_close_fd_if_open()' "$TMP/target"
grep -Fq '   ax6_apply_lock_release' "$TMP/target"
grep -Fq 'stop requested during core check' "$TMP/target"
grep -Fq 'ax6_now_stop_token' "$TMP/target"
grep -Fq 'ax6_stop_token_changed()' "$TMP/target"
grep -Fq 'AX6_STOP_TOKEN_FILE' "$TMP/target"
test "$(grep -Fc 'ax6_apply_lock_release()' "$TMP/target")" -eq 1
grep -Fq '   ax6_apply_lock_release' "$TMP/target"
grep -Fq 'stop requested during core check' "$TMP/target"
grep -Fq 'ax6_now_stop_token' "$TMP/target"
grep -Fq 'ax6_stop_token_changed()' "$TMP/target"
grep -Fq 'AX6_STOP_TOKEN_FILE' "$TMP/target"
! grep -Fq '( exec 9>&- 1000>&-; check_core_status ) &' "$TMP/target"
grep -Fq '   ax6_core_reverted=0' "$TMP/target"
grep -Fq '         ax6_core_reverted=1' "$TMP/target"
grep -Fq '[ "${ax6_core_reverted:-0}" = "1" ] || revert_firewall' "$TMP/target"
test "$(grep -Fc '         revert_firewall' "$TMP/target")" -eq 1
# TUN mutations and final apply are inside the revert-before-apply design.
test "$(grep -Fc 'ax6_apply_lock_acquire || return 1' "$TMP/target")" -eq 2

# Idempotent apply is byte-identical; drift is rejected.
sha1=$(shasum -a 256 "$TMP/target" | awk '{print $1}')
python3 "$INJ" apply "$TMP/target" >/dev/null
sha2=$(shasum -a 256 "$TMP/target" | awk '{print $1}')
test "$sha1" = "$sha2"

sed '/ax6_apply_lock_acquire || return \$?/d' "$TMP/target" > "$TMP/drift"
if python3 "$INJ" check "$TMP/drift" >/dev/null 2>&1; then
	echo "apply-lock drift unexpectedly passed check" >&2
	exit 1
fi

# release must not permanently redirect this shell's stderr (R2A-01).
AX6_APPLY_LOCK_FILE="$TMP/apply2.lock" sh -c '
  LOG_WARN() { :; }
  . "$0"
  ax6_apply_lock_acquire
  ax6_apply_lock_release
  echo LEAK >&2
' "$TMP/target" 2> "$TMP/stderr-after-release"
grep -Fq LEAK "$TMP/stderr-after-release"

# Stop-intent guard: differing token must skip uci enable=0 / stop; same token proceeds.
TOK="$TMP/stop.token"
: > "$TOK"
cat > "$TMP/token-test.sh" <<'SH'
#!/bin/sh
LOG_WARN() { printf 'WARN %s\n' "$*"; }
. "$1"
log=$2
uci() { printf 'UCI %s\n' "$*" >> "$log"; }
stop() { printf 'STOP\n' >> "$log"; }
start_fail
printf 'REACHED\n'
SH
printf 'old-token\n' > "$TOK"
AX6_STOP_TOKEN_FILE="$TOK" sh -c '
  LOG_WARN() { :; }
  . "$0"
  ax6_check_stop_token=old-token
  logfile=$2
  printf "new-token\n" > "$1"
  uci() { echo "UCI $*" >> "$logfile"; }
  stop() { echo STOP >> "$logfile"; }
  start_fail
' "$TMP/target" "$TOK" "$TMP/tok-log" > "$TMP/tok-out" 2>&1 || true
! grep -Fq UCI "$TMP/tok-log" 2>/dev/null
! grep -Fq STOP "$TMP/tok-log" 2>/dev/null
printf 'same-token\n' > "$TOK"
AX6_STOP_TOKEN_FILE="$TOK" sh -c '
  LOG_WARN() { :; }
  . "$0"
  ax6_check_stop_token=same-token
  logfile=$2
  uci() { echo "UCI $*" >> "$logfile"; }
  stop() { echo STOP >> "$logfile"; }
  start_fail
' "$TMP/target" "$TOK" "$TMP/tok-log2" > /dev/null 2>&1 || true
grep -Fq 'UCI -q set openclash.config.enable=0' "$TMP/tok-log2"
grep -Fq 'STOP' "$TMP/tok-log2"


# Real flock contention/timeout/release. Linux CI has flock; macOS may not.
if ! command -v flock >/dev/null 2>&1; then
	echo 'test-openclash-apply-lock: SKIP flock behavior (flock unavailable)'
echo 'test-openclash-apply-lock: PASS'
	exit 0
fi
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
AX6_APPLY_LOCK_FILE="$LOCK" sh "$TMP/reentry.sh" "$TMP/helper.sh" | grep -Fq REENTRY_OK

	echo 'test-openclash-apply-lock: PASS'
