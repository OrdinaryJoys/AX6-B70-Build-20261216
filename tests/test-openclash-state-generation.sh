#!/bin/sh
# B82 effective-state generation/applied publisher tests.
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
INJ="$ROOT/.github/scripts/inject-openclash-state-generation.py"
TMP=$(mktemp -d "${TMPDIR:-/tmp}/openclash-state-gen.XXXXXX")
cleanup_test() { status=$?; trap - EXIT HUP INT TERM; rm -rf "$TMP"; exit "$status"; }
trap cleanup_test EXIT HUP INT TERM

python3 - "$INJ" "$TMP/init" <<'PY'
import importlib.util, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location('sg', sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
sites = '''
start_service()
{
      get_config
      event core
}
reload_service()
{
   get_config
   event mutate
}
stop_service()
{
   local ax6_fresh_state=1
   get_config
   event cleanup
   procd_close_service "set"
}
restart()
{
   stop_service
   start
}
'''
Path(sys.argv[2]).write_text('#!/bin/sh\n' + m.OLD_PUBLISH + m.OLD_APPLY + sites)
PY
chmod 755 "$TMP/init"
python3 "$INJ" apply "$TMP/init" >/dev/null
python3 "$INJ" check "$TMP/init" >/dev/null
cp "$TMP/init" "$TMP/once"
python3 "$INJ" apply "$TMP/init" >/dev/null
cmp "$TMP/init" "$TMP/once"
sed '/^   ax6_reload_state_rc=/d' "$TMP/init" > "$TMP/drift"
if python3 "$INJ" check "$TMP/drift" >/dev/null 2>&1; then
	echo 'Missing reload failure check passed' >&2
	exit 1
fi
[ -x "$TMP/init" ] || { echo "state-generation apply lost target mode" >&2; exit 1; }
sh -n "$TMP/init"

# Source the injected functions; driver calls the publisher/wrapper directly.
cat > "$TMP/driver.sh" <<'SH'
#!/bin/sh
. "$1"
uci_get_config() { printf '%s\n' "${TEST_EN_MODE:-fake-ip}"; }
LOG_WARN() { :; }
LOG_ERROR() { :; }
set_firewall() { return "${TEST_SET_RC:-0}"; }
AX6_FW_EFFECTIVE_STATE=$2
en_mode=fake-ip; ipv6_enable=1; ipv6_mode=3; enable_udp_proxy=1; enable_v6_udp_proxy=0
fakeip_range=198.18.0.1/16; fakeip_range6=fdfe:dcba:9876::1/64; fake_ip_range6_enable=1
router_self_proxy=1; enable_redirect_dns=1
ax6_publish_effective_state || exit 10
g1=$(sed -n 's/^generation=//p' "$AX6_FW_EFFECTIVE_STATE")
[ -n "$g1" ] || exit 11
[ "$(sed -n 's/^applied=//p' "$AX6_FW_EFFECTIVE_STATE")" = "" ] || exit 12
grep -q '^published_at=' "$AX6_FW_EFFECTIVE_STATE" || exit 13
ax6_publish_effective_state || exit 14
[ "$(sed -n 's/^generation=//p' "$AX6_FW_EFFECTIVE_STATE")" = "$g1" ] || exit 15
ax6_proxy_apply_firewall || exit 16
[ "$(sed -n 's/^applied=//p' "$AX6_FW_EFFECTIVE_STATE")" = "$g1" ] || exit 17
fakeip_range=10.0.0.1/16
ax6_publish_effective_state || exit 18
g2=$(sed -n 's/^generation=//p' "$AX6_FW_EFFECTIVE_STATE")
[ -n "$g2" ] && [ "$g2" != "$g1" ] || exit 19
[ "$(sed -n 's/^applied=//p' "$AX6_FW_EFFECTIVE_STATE")" = "" ] || exit 20
echo "generation=$g1 new=$g2 applied-cleared"
SH
chmod +x "$TMP/driver.sh"
out=$(AX6_FW_EFFECTIVE_STATE="$TMP/state1" sh "$TMP/driver.sh" "$TMP/init" "$TMP/state1")
echo "$out" | grep -q 'applied-cleared'
grep -q '^generation=' "$TMP/state1"
grep -q '^applied=' "$TMP/state1"

# Failure to compute generation must remove stale state and return nonzero.
mkdir -p "$TMP/badbin"
printf '#!/bin/sh\nexit 1\n' > "$TMP/badbin/sha256sum"
chmod +x "$TMP/badbin/sha256sum"
printf 'generation=stale\napplied=stale\n' > "$TMP/state-stale"
cat > "$TMP/fail.sh" <<'SH'
#!/bin/sh
. "$1"
uci_get_config() { printf 'fake-ip\n'; }
LOG_WARN() { :; }
LOG_ERROR() { :; }
AX6_FW_EFFECTIVE_STATE=$2
en_mode=fake-ip; ipv6_enable=0; ipv6_mode=0; enable_udp_proxy=1; enable_v6_udp_proxy=0
fakeip_range=198.18.0.1/16; fakeip_range6=0; fake_ip_range6_enable=0
router_self_proxy=1; enable_redirect_dns=1
ax6_publish_effective_state
rc=$?
[ "$rc" -ne 0 ] || exit 30
[ ! -e "$2" ] || exit 31
exit 0
SH
PATH="$TMP/badbin:$PATH" sh "$TMP/fail.sh" "$TMP/init" "$TMP/state-stale" 2>/dev/null

# Negative controls run only extracted functions with private state and stubs.
cat > "$TMP/errors.sh" <<'SH'
#!/bin/sh
. "$1"
AX6_FW_EFFECTIVE_STATE=$2
state=$2
uci_get_config() { echo fake-ip; }
LOG_WARN() { :; }
LOG_ERROR() { :; }
set_firewall() { return "${set_rc:-0}"; }
fail() { echo "state error test failed: $*" >&2; exit 1; }
assert_rc() {
   wanted=$1
   shift
   got=0
   "$@" || got=$?
   [ "$got" = "$wanted" ] || fail "$* status $got, wanted $wanted"
}
applied() { sed -n '/^applied=/p' "$state"; }
assert_rc 0 ax6_publish_effective_state
first=$AX6_EFFECTIVE_GEN
digest=$(head -n 10 "$state" | sha256sum) || fail "reference hash"
[ "${digest%% *}" = "$first" ] || fail "generation changed with metadata"
(
   ax6_state_uptime() { ax6_published_at=240; }
   sed 's/^published_at=.*/published_at=10/' "$state" > "$state.s"
   mv "$state.s" "$state" || fail "set pending age"
   assert_rc 0 ax6_publish_effective_state
   grep -qx published_at=10 "$state" || fail "pending state grace period renewed"
   ax6_fresh_state=1
   assert_rc 0 ax6_publish_effective_state
   grep -qx published_at=240 "$state" || fail "new start reused old grace period"
) || fail "pending timestamp"
assert_rc 1 ax6_mark_effective_state_applied
assert_rc 0 ax6_publish_effective_state

set_rc=37
assert_rc 37 ax6_proxy_apply_firewall
[ "$(applied)" = 'applied=' ] || fail "installation failure stamped"
set_rc=0
assert_rc 0 ax6_proxy_apply_firewall
[ "$(applied)" = "applied=$first" ] || fail "stamp missing"
assert_rc 0 ax6_publish_effective_state
[ "$(applied)" = "applied=$first" ] || fail "pre-probe stamp lost"
assert_rc 0 ax6_clear_effective_state_applied
[ "$(applied)" = 'applied=' ] || fail "stale stamp retained"
ax6_defer_stamp=1
assert_rc 0 ax6_proxy_apply_firewall
[ "$(applied)" = 'applied=' ] || fail "TUN stamp premature"
ax6_defer_stamp=0
assert_rc 0 ax6_mark_effective_state_applied
ax6_fresh_state=1
assert_rc 0 ax6_publish_effective_state
[ "$(applied)" = 'applied=' ] || fail "fresh start inherited old stamp"
ax6_fresh_state=0
fakeip_range=198.18.0.1/16
assert_rc 0 ax6_publish_effective_state
second=$AX6_EFFECTIVE_GEN
cp "$state" "$state.saved" || fail save
AX6_EFFECTIVE_GEN=$first
assert_rc 1 ax6_proxy_apply_firewall
assert_rc 1 ax6_clear_effective_state_applied
cmp "$state" "$state.saved" || fail "superseded snapshot overwritten"
AX6_EFFECTIVE_GEN=
assert_rc 1 ax6_proxy_apply_firewall
AX6_EFFECTIVE_GEN=$second
assert_rc 0 ax6_proxy_apply_firewall
assert_rc 0 ax6_clear_effective_state_applied
for field in generation applied published_at request_id owner; do
   sed "/^$field=/d" "$state.saved" > "$state"
   assert_rc 1 ax6_proxy_apply_firewall
   cat "$state.saved" > "$state"
   grep "^$field=" "$state.saved" >> "$state"
   assert_rc 1 ax6_proxy_apply_firewall
done
for mutation in 's/^en_mode=.*/en_mode=redir-host/' 's/^applied=.*/applied=invalid/' \
   's/^published_at=.*/published_at=001/' 's/^request_id=.*/request_id=invalid/' \
   's/^owner=.*/owner=start/'; do
   sed "$mutation" "$state.saved" > "$state" || fail mutation
   cp "$state" "$state.bad" || fail save
   assert_rc 1 ax6_proxy_apply_firewall
   assert_rc 1 ax6_clear_effective_state_applied
   cmp "$state" "$state.bad" || fail "invalid state rewritten"
done
cat "$state.saved" > "$state"
printf '\000' >> "$state"
assert_rc 1 ax6_proxy_apply_firewall
rm -f "$state"
assert_rc 1 ax6_proxy_apply_firewall
cp "$state.saved" "$state" || fail restore
(
   mv() { return 1; }
   assert_rc 1 ax6_proxy_apply_firewall
) || fail "failed rename"
(
   mv() { return 0; }
   assert_rc 1 ax6_proxy_apply_firewall
) || fail "no-op rename"
(
   chmod() { return 1; }
   assert_rc 1 ax6_proxy_apply_firewall
) || fail chmod
cmp "$state" "$state.saved" || fail "failed stamp altered state"
(
   exec 6>>"$state.lock"
   flock -n 6 || fail "state lock leaked"
   assert_rc 1 ax6_proxy_apply_firewall
   assert_rc 1 ax6_publish_effective_state
   [ -z "$AX6_EFFECTIVE_GEN" ] || fail "retained generation after lock failure"
   [ -z "$AX6_EFFECTIVE_REQUEST" ] || fail "retained request after lock failure"
) || fail "writer contention"
cmp "$state" "$state.saved" || fail "failed writer changed state"
assert_rc 0 ax6_proxy_apply_firewall

# A child gets the parent's original credentials. A fresh identical publish
# and A -> B -> A must each fence that child, even within one uptime tick.
(
   ax6_state_uptime() { ax6_published_at=240; }
   ax6_fresh_state=start
   for mode in identical aba; do
      assert_rc 0 ax6_publish_effective_state
      old_request=$AX6_EFFECTIVE_REQUEST
      (
         if [ "$mode" = aba ]; then
            fakeip_range=10.0.0.1/16
            assert_rc 0 ax6_publish_effective_state
            fakeip_range=198.18.0.1/16
         fi
         assert_rc 0 ax6_publish_effective_state
         [ "$AX6_EFFECTIVE_GEN" = "$second" ] || fail "A generation drift"
         [ "$AX6_EFFECTIVE_REQUEST" != "$old_request" ] || fail "request reused"
         [ "$mode" = identical ] || assert_rc 0 ax6_mark_effective_state_applied
      ) || fail "new publication"
      cp "$state" "$state.new" || fail save
      assert_rc 1 ax6_mark_effective_state_applied
      assert_rc 1 ax6_clear_effective_state_applied
      cmp "$state" "$state.new" || fail "old $mode worker changed newer request"
   done
   ax6_fresh_state=0
   sed 's/^ipv6_enable=0/ipv6_enable=1/' "$state" > "$state.bad"
   mv "$state.bad" "$state" || fail mutation
   assert_rc 0 ax6_publish_effective_state
   [ "$(applied)" = 'applied=' ] || fail "damaged payload stamp inherited"
   assert_rc 0 ax6_mark_effective_state_applied
   mv() {
      command mv "$@" || return 1
      sed 's/^ipv6_enable=0/ipv6_enable=1/' "$state" > "$state.bad" &&
         command mv "$state.bad" "$state"
   }
   assert_rc 1 ax6_clear_effective_state_applied
   [ ! -e "$state" ] || fail "incorrect rename content accepted"
   assert_rc 1 ax6_publish_effective_state
   [ ! -e "$state" ] || fail "incorrect publication retained"
) || fail "request identity or payload"
(
   ax6_state_new_request() { return 1; }
   assert_rc 1 ax6_publish_effective_state
   [ -z "$AX6_EFFECTIVE_REQUEST" ] || fail "identity failure fell back to previous request"
) || fail "request identity failure"
(
   fakeip_range='10.0.0.1/16
generation=unexpected'
   assert_rc 1 ax6_publish_effective_state
   [ ! -e "$state" ] || fail "multiline input accepted"
) || fail "field validation"

(
   ax6_fresh_state=0
   ax6_fw4_start=135
   assert_rc 0 ax6_publish_effective_state
   assert_rc 0 ax6_mark_effective_state_applied
   assert_rc 0 ax6_publish_effective_state
   [ "$(applied)" = 'applied=' ] || fail "fw4 inherited pre-commit stamp"
) || fail "fw4 invalidation"

(
   ax6_fresh_state=start
   ax6_state_uptime() { ax6_published_at=$tick; }
   tick=0
   assert_rc 0 ax6_publish_effective_state
   ( ax6_fresh_state=0; tick=119; assert_rc 1 ax6_publish_effective_state ) || fail zero
   ( assert_rc 0 ax6_mark_effective_state_applied ) || fail sibling
   assert_rc 0 ax6_clear_effective_state_applied
   [ "$(applied)" = applied= ] || fail "stale hint authorized wrong state"
   ( cmp() { return 2; }; assert_rc 1 ax6_mark_effective_state_applied ) || fail "cmp error"
   assert_rc 0 ax6_mark_effective_state_applied
   cp "$state" "$state.orig"
   rm -f "$state"; ln -s "$state.orig" "$state"
   assert_rc 1 ax6_clear_effective_state_applied
   rm "$state"; mv "$state.orig" "$state"
) || fail "complete comparison"
# Simulate rc.common wrappers, including status-masking calls after each hook.
LOG_TIP() { :; }
events="$state.events"
event() { echo "$1" >> "$events"; }
get_config() { return "$get_rc"; }
procd_close_service() { event close; return "$close_rc"; }
start() { event start; }
run_start() ( start_service; event watchdog; )
run_stop() ( stop_service; event delete; service_stopped; )
run_hook() {
   : > "$events"
   assert_rc "$2" "$1"
   actual=$(paste -sd, "$events")
   [ "$actual" = "$3" ] || fail "$1 events $actual, expected $3"
}
close_rc=0
get_rc=37
run_hook run_start 37 ''
run_hook reload_service 37 ''
run_hook run_stop 37 'cleanup,close,delete'
run_hook restart 37 'cleanup,close'
close_rc=23
run_hook run_stop 37 'cleanup,close,delete'
get_rc=0
run_hook run_stop 23 'cleanup,close,delete'
close_rc=0
run_hook run_start 0 'core,watchdog'
run_hook reload_service 0 'mutate'
run_hook run_stop 0 'cleanup,close,delete'
run_hook restart 0 'cleanup,close,start'

# Real guards, controlled monotonic time. An unrelated same-input reload
# must not strand the pending startup worker, even if it never reaches apply.
(
   get_config() { ax6_publish_effective_state; }
   ax6_state_uptime() { ax6_published_at=$tick; }
   tick=100
   assert_rc 0 start_service
   grep -qx owner=start "$state" || fail "startup owner missing"
   cp "$state" "$state.start" || fail save
   for tick in 100 159 219; do
      (
         assert_rc 1 reload_service
         [ -z "$AX6_EFFECTIVE_REQUEST" ] || fail "rejected reload retained credentials"
         assert_rc 1 ax6_mark_effective_state_applied
         cmp "$state" "$state.start" || fail "pending start preempted"
      ) || fail "pending reload at $tick"
   done
   assert_rc 0 ax6_mark_effective_state_applied
   assert_rc 0 reload_service
   grep -qx owner=reload "$state" || fail "completed start blocked reload"
   [ "$(applied)" = "applied=$AX6_EFFECTIVE_GEN" ] || fail "probe lost valid stamp"

   ax6_fresh_state=restore
   tick=250
   assert_rc 0 reload_service
   grep -qx owner=restore "$state" || fail "restore owner missing"
   [ "$(applied)" = 'applied=' ] || fail "restore inherited confirmation"
   ( ax6_fresh_state=0; tick=259; assert_rc 1 reload_service ) || fail "restore displaced"
   assert_rc 0 ax6_mark_effective_state_applied
   ax6_fresh_state=0
   tick=300
   assert_rc 0 start_service
   tick=420
   ( assert_rc 0 reload_service ) || fail "expired start blocked reload"
   grep -qx published_at=300 "$state" || fail "expired start grace renewed"
   assert_rc 1 ax6_mark_effective_state_applied
   assert_rc 1 ax6_clear_effective_state_applied

   assert_rc 0 start_service
   ( fakeip_range=10.0.0.1/16; assert_rc 0 reload_service ) || fail "changed input blocked"
   assert_rc 1 ax6_mark_effective_state_applied
   assert_rc 0 start_service
   ( assert_rc 0 start_service ) || fail "fresh start blocked"
   assert_rc 1 ax6_mark_effective_state_applied
   assert_rc 0 start_service
   (
      assert_rc 0 stop_service
      assert_rc 1 ax6_mark_effective_state_applied
      [ "$(applied)" = 'applied=' ] || fail "stop confirmed a ruleset"
   ) || fail "stop blocked or stamped"
   grep -qx owner=stop "$state" || fail "stop owner missing"
   assert_rc 1 ax6_mark_effective_state_applied
   assert_rc 0 start_service
   assert_rc 0 ax6_mark_effective_state_applied
) || fail "startup ownership"
# Subscription download can outlast the revert's pending window. Restore
# needs its own full grace period, without renewing it on ordinary reloads.
(
   state="$state.subscription"
   AX6_FW_EFFECTIVE_STATE=$state
   get_config() { ax6_publish_effective_state; }
   ax6_state_uptime() { ax6_published_at=$tick; }
   tick=99
   assert_rc 0 start_service
   assert_rc 0 ax6_mark_effective_state_applied
   tick=100
   assert_rc 0 reload_service revert
   assert_rc 0 ax6_clear_effective_state_applied
   grep -qx published_at=100 "$state" || fail "revert time"
   [ "$(applied)" = 'applied=' ] || fail "revert retained confirmation"
   tick=230
   ax6_fresh_state=restore
   assert_rc 0 reload_service restore
   cp "$state" "$state.restore" || fail save
   ax6_fresh_state=0
   for tick in 231 349; do
      ( assert_rc 1 reload_service manual ) || fail "restore displaced at $tick"
      cmp "$state" "$state.restore" || fail "pending restore changed"
   done
   grep -qx published_at=230 "$state" || fail "restore inherited revert time"
   tick=350
   ( assert_rc 0 reload_service manual ) || fail "expired restore blocked reload"
   grep -qx published_at=230 "$state" || fail "ordinary reload renewed grace"
   assert_rc 1 ax6_mark_effective_state_applied
) || fail "subscription restore grace"
echo 'state owner: pending, timeout, restart and stop controls passed'
echo 'state errors: publish, stamp, lock and rc.common controls passed'
SH
sh "$TMP/errors.sh" "$TMP/init" "$TMP/test-state"

echo 'test-openclash-state-generation: PASS'
