#!/bin/sh
# Behavioral test for ax6_reload_reassert_tun_policy (IPv4/IPv6 TUN).
# Extracts the helper from an injector-produced init and runs it with mock
# ip/pidof/proxy_throw_route_add. No real netfilter/ip state is touched.

set -eu

ROOT=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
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
proxy_throw_route_add()
{
   local cidr fakeprefix
   fakeprefix=$(echo "$1" | cut -d'/' -f1 | cut -d'.' -f1,2)
   for cidr in $PROXY_THROW_NETS; do
      [ "$(echo "$cidr" | cut -d'.' -f1,2)" = "$fakeprefix" ] && continue
      ip route replace throw "$cidr" table "$PROXY_ROUTE_TABLE" 2>/dev/null
   done
}
revert_firewall()
{
   ip -6 rule del iif lo to "$fakeip_range6" lookup "$PROXY_ROUTE_TABLE" pref 1887
}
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
sed -n '/^# AX6 TUN policy reassert v3 begin$/,/^# AX6 TUN policy reassert v3 end$/p' \
	"$TMP/init" > "$TMP/helper.sh"
[ -s "$TMP/helper.sh" ]

cat > "$TMP/run.sh" <<'RUNNER'
#!/bin/sh
LOG="$1"
dups=${MOCK_DUP_RULES:-0}
LOG_ERROR() { printf 'ERR %s\n' "$*" >> "$LOG"; }
LOG_WARN() { printf 'WARN %s\n' "$*" >> "$LOG"; }
pidof() { [ "${MOCK_CLASH:-1}" = 1 ]; }
ip() {
	printf 'IP %s\n' "$*" >> "$LOG"
	case "$*" in
		"link show utun") [ "${MOCK_UTUN:-1}" = 1 ] ;;
		"rule show"|"-6 rule show")
			case "$MOCK_POLICY" in
				full-mask) echo '1888: from all fwmark 354/0xffffffff lookup 354' ;;
				partial-mask) echo '1888: from all fwmark 0x162/0xfff lookup 354' ;;
				misplaced) echo '1889: from all fwmark 0x162 lookup 354' ;;
				*) echo '1888: from all fwmark 0x162 lookup 354' ;;
			esac
			if [ "${fake_added:-0}" = 1 ] && [ "$MOCK_POLICY" != missing-1887 ]; then
				case "$MOCK_POLICY" in
					wrong-dst) dest=fdfe:dcba:9877::1/64 ;;
					wrong-host) dest=fdfe:dcba:9876::2/64 ;;
					wrong-prefix) dest=fdfe:dcba:9876::1/65 ;;
					expanded) dest=FDFE:DCBA:9876:0000:0000:0000:0000:0001/64 ;;
					*) dest=fdfe:dcba:9876::1/64 ;;
				esac
				echo "1887: from all to $dest iif lo lookup 354"
			fi
			case "$MOCK_POLICY" in
				duplicate) echo '1888: from all fwmark 0x162 lookup 354' ;;
				unrelated) echo '1888: from all fwmark 0x163 lookup 355' ;;
				other-priority) echo '1889: from all fwmark 0x162 lookup 354' ;;
				other-table) echo '1890: from all fwmark 354 lookup 355' ;;
				foreign) echo '1887: from all to fdfe::/64 lookup 354' ;;
				cleanup) echo '1887: from all to fdfe::/64 iif lo lookup 354' ;;
				dump-error) return 2 ;;
			esac ;;
		"-6 rule add iif lo "*) fake_added=1 ;;
		"-6 route show table 0x162")
			if [ "$MOCK_POLICY" = wrong-v6 ]; then
				echo 'default dev utun1 metric 1024 pref medium'
			else
				echo 'default dev utun metric 1024 pref medium'
			fi ;;
		"route show table 0x162")
			echo 'default dev utun scope link'
			if [ "${MOCK_MISSING_THROW:-0}" = 1 ]; then
				printf '%s\n' 'throw 0.0.0.0/8' 'throw 10.0.0.0/8' 'throw 100.64.0.0/10' 'throw 127.0.0.0/8' 'throw 169.254.0.0/16' 'throw 172.16.0.0/12'
			else
				printf '%s\n' 'throw 0.0.0.0/8' 'throw 10.0.0.0/8' 'throw 100.64.0.0/10' 'throw 127.0.0.0/8' 'throw 169.254.0.0/16' 'throw 172.16.0.0/12' 'throw 192.168.0.0/16'
			fi ;;
		"rule del "*|*" rule del "*)
			[ "$MOCK_POLICY" = endless ] && return 0
			if [ "$dups" -gt 0 ]; then dups=$((dups-1)); return 0; fi
			return 1 ;;
		"route replace default dev utun table 0x162")
			[ "${MOCK_FAIL_V4_ROUTE:-0}" = 1 ] && return 1
			return 0 ;;
		*) return 0 ;;
	esac
}
proxy_throw_route_add() { printf 'THROW %s\n' "$*" >> "$LOG"; }
PROXY_FWMARK=0x162
PROXY_ROUTE_TABLE=0x162
PROXY_THROW_NETS='0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16'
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
		MOCK_FAIL_V4_ROUTE="${MOCK_FAIL_V4_ROUTE:-0}" \
		MOCK_MISSING_THROW="${MOCK_MISSING_THROW:-0}" \
		MOCK_POLICY="${MOCK_POLICY:-}" \
		MOCK_DUP_RULES="${MOCK_DUP_RULES:-0}" \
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

# Required utun absent: never confirm, do not change route/rule.
run_case utunmissing 1 0 1 1 3 0 0 1 fake-ip
has utunmissing 'WARN AX6 TUN policy: required utun missing'
has utunmissing 'RC=1'
lacks utunmissing 'IP route replace'
lacks utunmissing 'IP rule add'
lacks utunmissing 'IP -6 rule add'
lacks utunmissing 'THROW '
lacks utunmissing 'ERR '

# Losing the core during TUN restoration invalidates the reload.
run_case clashoff 0 1 1 1 3 0 0 1 fake-ip
has clashoff 'RC=1'
lacks clashoff 'IP '
has clashoff 'WARN AX6 TUN policy: core stopped during reload'
lacks clashoff 'ERR '

# non-TUN + IPv6 off: no-op.
run_case noop 1 1 '' 0 0 0 0 1 fake-ip
has noop 'RC=0'
lacks noop 'IP '
lacks noop 'WARN '
lacks noop 'ERR '

# fake-ip6 rule condition false (redir-host, redirect=2): no 1887 rule.
run_case fake6-off 1 1 '' 1 3 1 0 2 redir-host
has fake6-off 'IP -6 route replace default dev utun table 0x162'
lacks fake6-off '1887'
lacks fake6-off 'ERR '

# fake-ip6 rule condition true via redirect_dns!=2 and en_mode=fake-ip.
run_case fake6-on 1 1 '' 1 3 1 0 1 fake-ip
has fake6-on 'IP -6 rule add iif lo to fdfe:dcba:9876::1/64 lookup 0x162 pref 1887'
lacks fake6-on 'ERR '

# IPv4 route failure: rc1, no IPv6 writes.
MOCK_FAIL_V4_ROUTE=1 run_case failv4 1 1 1 1 3 0 0 1 fake-ip
has failv4 'ERR AX6 TUN policy: IPv4 route restore failed'
has failv4 'RC=1'
lacks failv4 'IP -6'
lacks failv4 'THROW '
MOCK_FAIL_V4_ROUTE=0

# Partial throw-route failure is caught (upstream helper returns success).
MOCK_MISSING_THROW=1 run_case missingthrow 1 1 1 0 0 0 0 1 fake-ip
has missingthrow 'ERR AX6 TUN policy: IPv4 route or rule restore incomplete'
has missingthrow 'RC=1'
lacks missingthrow 'IP -6'
MOCK_MISSING_THROW=0

# One duplicate exact fwmark rule: del loop retries then adds exactly one.
MOCK_DUP_RULES=1 run_case duprules 1 1 1 0 0 0 0 1 fake-ip
has duprules 'RC=0'
test "$(grep -Fc 'IP rule del fwmark 0x162 table 0x162' "$TMP/duprules.log")" -eq 2
test "$(grep -Fc 'IP rule add fwmark 0x162 table 0x162 pref 1888' "$TMP/duprules.log")" -eq 1
MOCK_DUP_RULES=0

for failure in duplicate dump-error wrong-v6 cleanup endless missing-1887 \
	other-priority other-table misplaced partial-mask wrong-dst wrong-host wrong-prefix; do
	MOCK_POLICY="$failure" run_case "$failure" 1 1 '' 1 3 1 1 1 fake-ip
	has "$failure" 'RC=1'
done
for success in unrelated full-mask expanded; do
	MOCK_POLICY="$success" run_case "$success" 1 1 1 1 3 1 1 1 fake-ip
	has "$success" 'RC=0'
done
has cleanup 'IP -6 rule del iif lo to fdfe::/64 table 0x162 pref 1887'
lacks cleanup 'IP -6 rule add iif lo'
test "$(grep -Fc 'IP -6 rule del fwmark' "$TMP/endless.log")" -eq 16
MOCK_POLICY=foreign run_case foreign 1 1 '' 1 3 1 1 1 fake-ip
lacks foreign 'IP -6 rule del iif lo'
has foreign 'RC=1'

echo "test-openclash-tun-policy-helper: PASS"
