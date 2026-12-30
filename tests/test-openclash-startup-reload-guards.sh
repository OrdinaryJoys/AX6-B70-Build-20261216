#!/bin/sh
# AX6 B76 startup/reload guards injector test.
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
HELPER="$ROOT/.github/scripts/inject-openclash-startup-reload-guards.py"
TMP=$(mktemp -d "${TMPDIR:-/tmp}/openclash-startup-guards.XXXXXX")
cleanup_test() {
	status=$?
	trap - EXIT HUP INT TERM
	rm -rf "$TMP"
	exit "$status"
}
trap cleanup_test EXIT HUP INT TERM

cat > "$TMP/init" <<'FIXTURE'
#!/bin/sh
check_core_status()
{
   if [ -n "$en_mode_tun" ] || [ "$ipv6_mode" -eq 2 ] || [ "$ipv6_mode" -eq 3 ]; then
      check_mod "tun"
      if [ -n "$(pidof clash)" ]; then
         if [ "$ipv6_mode" -eq 2 ] || [ "$ipv6_mode" -eq 3 ]; then
            ip -6 route add default dev utun table "$PROXY_ROUTE_TABLE"
            ip -6 rule add fwmark "$PROXY_FWMARK" table "$PROXY_ROUTE_TABLE" pref 1888
         fi
      fi
   fi
}
get_config()
{
   RAW_CONFIG_FILE="/tmp/fake.yaml"
   dns_port=7874
   [ -z "$dns_port" ] && dns_port=7874 && uci -q set openclash.config.dns_port=7874
   uci -q commit openclash
}
reload_service()
{
   get_config
   if [ "${1:-}" = firewall ]; then
      ax6_apply_lock_acquire || return $?
      record_apply
   fi
   if pidof clash >/dev/null && [ "$enable" == "1" ] && [ "$1" == "manual" ]; then
      ax6_proxy_apply_firewall || return $?
   fi
}
FIXTURE
cp "$TMP/init" "$TMP/target"

if python3 "$HELPER" check "$TMP/target" >/dev/null 2>&1; then
	echo "unpatched init unexpectedly passed check" >&2
	exit 1
fi
python3 "$HELPER" apply "$TMP/target"
python3 "$HELPER" check "$TMP/target"
sh -n "$TMP/target"

test "$(grep -Fc '# AX6 IPv6 TUN startup guard v1' "$TMP/target")" -eq 1
test "$(grep -Fc '# AX6 reload serialization v1' "$TMP/target")" -eq 1
test "$(grep -Fc '# AX6 effective state v1' "$TMP/target")" -eq 1
grep -Fq 'ax6_publish_effective_state()' "$TMP/target"
grep -Fq '   ax6_publish_effective_state' "$TMP/target"
test "$(grep -Fc 'ax6_publish_effective_state' "$TMP/target")" -eq 2
# Lock must be acquired before get_config so state publication happens under the lock.
rline=$(grep -nF 'reload_service()' "$TMP/target" | cut -d: -f1 | head -1)
lline=$(grep -nF '# AX6 reload serialization v1' "$TMP/target" | cut -d: -f1 | head -1)
gline=$(awk -v start="$rline" 'NR > start && $0 == "   get_config" { print NR; exit }' "$TMP/target")
[ -n "$gline" ] && [ "$lline" -lt "$gline" ]
grep -Fq 'if [ -n "$en_mode_tun" ] || { [ "$ipv6_enable" = "1" ] && { [ "$ipv6_mode" -eq 2 ] || [ "$ipv6_mode" -eq 3 ]; }; }; then' "$TMP/target"
grep -Fq 'if [ "$ipv6_enable" = "1" ] && { [ "$ipv6_mode" -eq 2 ] || [ "$ipv6_mode" -eq 3 ]; }; then' "$TMP/target"
grep -Fq 'exec 9>>/tmp/ax6-openclash-reload.lock' "$TMP/target"
grep -Fq 'while ! flock -n 9; do' "$TMP/target"
grep -Fq 'AX6 reload lock timeout after ~120s' "$TMP/target"

# Execute the injected reload and apply lock helpers against a synthetic clock.
# Only redirect the uptime and fd9 paths; fd8 uses the existing override.
python3 -IB - "$ROOT/.github/scripts/inject-openclash-apply-serialization.py" "$TMP" <<'PY'
from pathlib import Path
import runpy, sys
td = Path(sys.argv[2])
text = runpy.run_path(sys.argv[1])['HELPER'] + (td/'target').read_text()
for old, new in [('/proc/uptime', '"$CLOCK"'), ('/tmp/ax6-openclash-reload.lock', '"$RELOAD_LOCK"')]:
    if text.count(old) != 1:
        raise ValueError(f'fixture path drifted: {old}')
    text = text.replace(old, new)
(td/'budget-fixture').write_text(text)
PY
mkdir "$TMP/empty-path"
cat > "$TMP/run-budget" <<'SH'
. "$1/budget-fixture"
CLOCK=$1/clock
RELOAD_LOCK=$1/reload.lock
AX6_APPLY_LOCK_FILE=$1/apply.lock
AX6_APPLY_LOCK_TRIES=45
mode=$2
now=100
if [ "$3" = unset ]; then unset AX6_FW4_STARTED; else AX6_FW4_STARTED=$3; fi
tick() { now=$1; printf '%s.00 100.00\n' "$now" > "$CLOCK"; }
tick "$now"
LOG_WARN() { :; }
LOG_OUT() { :; }
pidof() { return 1; }
get_config() {
   printf 'config '
   case "$mode" in
      prepare-timeout) tick 150 ;;
      backward) tick 99 ;;
   esac
}
record_apply() { printf 'apply '; }
sleep() { tick $((now + 1)); }
if [ "$mode" = no-flock ]; then
   PATH="$1/empty-path"
else
   flock() {
      case "$mode:$2" in
         fd9:9) return 1 ;;
         fd8:8) return 1 ;;
         both*:9) [ "$now" -ge 135 ] || return 1 ;;
         both49:8) [ "$now" -ge 149 ] || return 1 ;;
         both50:8) [ "$now" -ge 150 ] || return 1 ;;
         cross-boundary:8) tick 150 ;;
      esac
      return 0
   }
fi
case "$mode" in
   no-argument) reload_service ;;
   unknown) reload_service recover ;;
   extra) reload_service firewall extra ;;
   *) reload_service firewall ;;
esac
printf 'rc=%s now=%s held=%s\n' "$?" "$now" "$ax6_apply_lock_held"
SH
check_reload() {
	actual=$(sh "$TMP/run-budget" "$TMP" "$1" "$2")
	if [ "$actual" != "$3" ]; then
		echo "reload fixture $1/$2: got '$actual', expected '$3'" >&2
		exit 1
	fi
}
for bad in '' 00 01 -1 15x 101 1000000000 50 49; do
	check_reload free "$bad" 'rc=1 now=100 held=0'
done
check_reload free 51 'config apply rc=0 now=100 held=1'
check_reload no-argument unset 'rc=64 now=100 held=0'
check_reload unknown unset 'rc=64 now=100 held=0'
check_reload extra unset 'rc=64 now=100 held=0'
check_reload no-flock unset 'rc=1 now=100 held=0'
check_reload fd9 unset 'rc=1 now=150 held=0'
check_reload fd8 unset 'config rc=1 now=144 held=0'
check_reload both49 unset 'config apply rc=0 now=149 held=1'
check_reload both50 unset 'config rc=1 now=150 held=0'
check_reload both49 99 'config rc=1 now=149 held=0'
check_reload prepare-timeout unset 'config rc=1 now=150 held=0'
check_reload cross-boundary unset 'config rc=1 now=150 held=0'
check_reload backward unset 'config rc=1 now=99 held=0'

# Idempotent.
before=$(sha256sum "$TMP/target" | cut -d' ' -f1)
python3 "$HELPER" apply "$TMP/target" >/dev/null
after=$(sha256sum "$TMP/target" | cut -d' ' -f1)
[ "$before" = "$after" ]

# Negative: inner IPv6 anchor missing -> fail closed, input untouched.
sed '/ip -6 route add default dev utun table "\$PROXY_ROUTE_TABLE"/d' "$TMP/init" > "$TMP/no-inner"
cp "$TMP/no-inner" "$TMP/no-inner-expected"
if python3 "$HELPER" apply "$TMP/no-inner" >/dev/null 2>&1; then
	echo "missing inner guard anchor unexpectedly accepted" >&2
	exit 1
fi
cmp -s "$TMP/no-inner" "$TMP/no-inner-expected"

# Negative: reload header missing -> fail closed.
sed 's/^reload_service()$/reload_service_renamed()/' "$TMP/init" > "$TMP/no-reload"
cp "$TMP/no-reload" "$TMP/no-reload-expected"
if python3 "$HELPER" apply "$TMP/no-reload" >/dev/null 2>&1; then
	echo "renamed reload_service unexpectedly accepted" >&2
	exit 1
fi
cmp -s "$TMP/no-reload" "$TMP/no-reload-expected"

# Negative: tampered guard text must not pass check.
sed 's/\[ "\$ipv6_enable" = "1" \] && { \[ "\$ipv6_mode" -eq 2 \]/[ "$ipv6_enable" = "1" ] \&\& { [ "$ipv6_mode" -eq 9 ]/' \
	"$TMP/target" > "$TMP/drift"
if python3 "$HELPER" check "$TMP/drift" >/dev/null 2>&1; then
	echo "drifted startup guard unexpectedly passed check" >&2
	exit 1
fi

# Execute the published effective-state function with mock variables.
sed -n '/^# AX6 effective state v1$/,/^}$/p' "$TMP/target" > "$TMP/state.sh"
cat > "$TMP/state-run.sh" <<'SH2'
#!/bin/sh
. "$1"
uci_get_config() { case "$1" in en_mode) echo "fake-ip-tun";; *) echo "";; esac; }
en_mode="normalized-ignored"
ipv6_enable=1; ipv6_mode=3; enable_udp_proxy=1; enable_v6_udp_proxy=0
fakeip_range=198.18.0.1/16; fakeip_range6='fdfe:dcba:9876::1/64'; fake_ip_range6_enable=1
router_self_proxy=1; enable_redirect_dns=1
ax6_publish_effective_state
cat "$AX6_FW_EFFECTIVE_STATE"
SH2
grep -Fq 'AX6_FW_EFFECTIVE_STATE' "$TMP/state.sh"
state_out=$(AX6_FW_EFFECTIVE_STATE="$TMP/effective.state" sh "$TMP/state-run.sh" "$TMP/state.sh")
test -s "$TMP/effective.state"
printf '%s
' "$state_out" | grep -Fxq 'en_mode=fake-ip-tun'
printf '%s
' "$state_out" | grep -Fxq 'fakeip_range=198.18.0.1/16'
printf '%s
' "$state_out" | grep -Fxq 'fake_ip_range6_enable=1'

echo "test-openclash-startup-reload-guards: PASS"
