#!/bin/sh
# Behavioral test for ax6_reload_reassert_tun_policy (IPv4/IPv6 TUN).
# Extracts the helper from an injector-produced init and runs it with mock
# ip/pidof/proxy_throw_route_add. No real netfilter/ip state is touched.

set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
INJECTOR="$ROOT/.github/scripts/inject-openclash-v6-tun-reload-fix.py"
TMP=$(mktemp -d "${TMPDIR:-/tmp}/openclash-tun-helper.XXXXXX")
cleanup_test() {
	status=$?
	trap - EXIT HUP INT TERM
	rm -rf "$TMP"
	exit "$status"
}
trap cleanup_test EXIT HUP INT TERM

cat > "$TMP/init" <<'FIXTURE'
#!/bin/sh
reload_service()
{
   get_config
   if pidof clash >/dev/null && [ "$enable" == "1" ] && [ "$1" == "firewall" ]; then
      ax6_proxy_apply_firewall || return $?
   fi
   if pidof clash >/dev/null && [ "$enable" == "1" ] && [ "$1" == "manual" ]; then
      ax6_proxy_apply_firewall || return $?
   fi
}
boot()
{
   :
}
FIXTURE
python3 "$INJECTOR" apply "$TMP/init" >/dev/null
python3 "$INJECTOR" check "$TMP/init" >/dev/null
sed -n '/^# AX6 TUN policy reassert v2 begin$/,/^# AX6 TUN policy reassert v2 end$/p' \
	"$TMP/init" > "$TMP/helper.sh"
[ -s "$TMP/helper.sh" ]

cat > "$TMP/run.sh" <<'RUNNER'
#!/bin/sh
LOG="$1"
LOG_ERROR() { printf 'ERR %s\n' "$*" >> "$LOG"; }
LOG_WARN() { printf 'WARN %s\n' "$*" >> "$LOG"; }
pidof() { [ "${MOCK_CLASH:-1}" = 1 ]; }
ip() {
	printf 'IP %s\n' "$*" >> "$LOG"
	case "$*" in
		"link show utun") [ "${MOCK_UTUN:-1}" = 1 ] ;;
		"rule del "*) return 1 ;;
		*" rule del "*) return 1 ;;
		*) return 0 ;;
	esac
}
proxy_throw_route_add() { printf 'THROW %s\n' "$*" >> "$LOG"; }
PROXY_FWMARK=0x162
PROXY_ROUTE_TABLE=0x162
RUNNER
cat "$TMP/helper.sh" >> "$TMP/run.sh"
printf '%s\n' 'ax6_reload_reassert_tun_policy' 'echo "RC=$?" >> "$LOG"' >> "$TMP/run.sh"
chmod 0755 "$TMP/run.sh"

# run_case name clash utun en_mode_tun ipv6_enable ipv6_mode fake6 self_proxy redirect_dns en_mode
run_case() {
	name=$1; clash=$2; utun=$3; tun4=$4; v6=$5; v6mode=$6
	fake6=$7; selfp=$8; redir=$9; mode=${10}
	LOG="$TMP/$name.log"; : > "$LOG"
	env -i PATH="$PATH" \
		MOCK_CLASH="$clash" MOCK_UTUN="$utun" \
		en_mode_tun="$tun4" ipv6_enable="$v6" ipv6_mode="$v6mode" \
		fake_ip_range6_enable="$fake6" router_self_proxy="$selfp" \
		enable_redirect_dns="$redir" en_mode="$mode" \
		fakeip_range='198.18.0.0/16' fakeip_range6='fdfe:dcba:9876::1/64' \
		"$TMP/run.sh" "$LOG"
}
has() { grep -Fq -- "$2" "$TMP/$1.log"; }
lacks() { ! grep -Fq -- "$2" "$TMP/$1.log"; }

# IPv4 TUN only: route + fwmark + throw routes; no IPv6 commands.
run_case v4only 1 1 1 0 0 0 0 1 fake-ip
has v4only 'IP link show utun'
has v4only 'IP route replace default dev utun table 0x162'
has v4only 'IP rule del fwmark 0x162 table 0x162'
has v4only 'IP rule add fwmark 0x162 table 0x162 pref 1888'
has v4only 'THROW 198.18.0.0/16'
has v4only 'RC=0'
lacks v4only 'IP -6'
lacks v4only '1887'
lacks v4only 'ERR '

# IPv6 TUN only (current B65 shape, fakeip6 rule disabled): v6 route + fwmark only.
run_case v6only 1 1 '' 1 3 0 0 1 fake-ip
has v6only 'IP -6 route replace default dev utun table 0x162'
has v6only 'IP -6 rule del fwmark 0x162 table 0x162'
has v6only 'IP -6 rule add fwmark 0x162 table 0x162 pref 1888'
has v6only 'RC=0'
lacks v6only 'IP route replace'
lacks v6only 'THROW '
lacks v6only '1887'
lacks v6only 'ERR '

# IPv4 + IPv6 TUN + fake-ip6 rule.
run_case both 1 1 1 1 3 1 1 1 fake-ip
has both 'IP route replace default dev utun table 0x162'
has both 'THROW 198.18.0.0/16'
has both 'IP -6 route replace default dev utun table 0x162'
has both 'IP -6 rule add iif lo to fdfe:dcba:9876::1/64 lookup 0x162 pref 1887'
has both 'RC=0'
lacks both 'ERR '

# IPv4 TUN + IPv6 mode 1: IPv4 only.
run_case v6mode1 1 1 1 1 1 0 0 1 fake-ip
has v6mode1 'IP route replace default dev utun table 0x162'
has v6mode1 'THROW 198.18.0.0/16'
lacks v6mode1 'IP -6'
lacks v6mode1 'ERR '

# utun absent: warn + skip, do not touch route/rule, rc0.
run_case utunmissing 1 0 1 1 3 0 0 1 fake-ip
has utunmissing 'WARN AX6 TUN policy: utun missing; skip restore'
has utunmissing 'RC=0'
lacks utunmissing 'IP route replace'
lacks utunmissing 'IP rule add'
lacks utunmissing 'IP -6 rule add'
lacks utunmissing 'THROW '
lacks utunmissing 'ERR '

# clash not running: no-op before utun/tool calls.
run_case clashoff 0 1 1 1 3 0 0 1 fake-ip
has clashoff 'RC=0'
lacks clashoff 'IP '
lacks clashoff 'WARN '
lacks clashoff 'ERR '

# non-TUN + IPv6 off: no-op.
run_case noop 1 1 '' 0 0 0 0 1 fake-ip
has noop 'RC=0'
lacks noop 'IP '
lacks noop 'WARN '
lacks noop 'ERR '

echo "test-openclash-tun-policy-helper: PASS"
