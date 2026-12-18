#!/bin/sh
# B80/B-05: proxy throw overlap must use CIDR containment, not first-two-octets.
# Applies the real v6 injector to an upstream-shaped init, then executes the
# patched upstream proxy_throw_route_add and the shared coverage helper with a
# mock ip. No real netfilter/ip state is touched.

set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
INJECTOR="$ROOT/.github/scripts/inject-openclash-v6-tun-reload-fix.py"
TMP=$(mktemp -d "${TMPDIR:-/tmp}/openclash-throw-cidr.XXXXXX")
cleanup_test() {
	status=$?
	trap - EXIT HUP INT TERM
	rm -rf "$TMP"
	exit "$status"
}
trap cleanup_test EXIT HUP INT TERM

cat > "$TMP/init" <<'FIXTURE'
#!/bin/sh
PROXY_FWMARK=0x162
PROXY_ROUTE_TABLE=0x162
PROXY_THROW_NETS="0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16"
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
grep -Fq 'ax6_proxy_throw_overlap "$1" "$cidr" && continue' "$TMP/init"
if grep -Fq 'fakeprefix=$(echo "$1"' "$TMP/init"; then
	echo "legacy first-two-octet throw coverage still present" >&2
	exit 1
fi

run_throw() {
	fake=$1; name=$2; LOG="$TMP/$name.log"; : > "$LOG"
	(
		ip() { printf '%s\n' "$*" >> "$LOG"; }
		. "$TMP/init"
		proxy_throw_route_add "$fake"
	)
}
has() { grep -Fq -- "$2" "$TMP/$1.log"; }
lacks() { ! grep -Fq -- "$2" "$TMP/$1.log"; }

# Default fake-ip range: all seven throw routes are required.
run_throw '198.18.0.1/16' default
for cidr in 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16; do
	has default "route replace throw $cidr table 0x162"
done

# Any overlap with a throw CIDR skips that throw (fake-ip routing stays intact).
run_throw '10.0.0.1/16' fake1016
lacks fake1016 'route replace throw 10.0.0.0/8 table 0x162'
has fake1016 'route replace throw 192.168.0.0/16 table 0x162'

run_throw '10.0.0.1/8' fake108
lacks fake108 'route replace throw 10.0.0.0/8 table 0x162'
has fake108 'route replace throw 0.0.0.0/8 table 0x162'
has fake108 'route replace throw 192.168.0.0/16 table 0x162'

# 172.17/16 overlaps 172.16/12 even though the first two octets differ:
# the old first-two-octet heuristic missed this. B2-01 fixed by overlap.
run_throw '172.17.0.1/16' fake172
lacks fake172 'route replace throw 172.16.0.0/12 table 0x162'
has fake172 'route replace throw 10.0.0.0/8 table 0x162'

run_throw '192.168.1.1/16' fake192
lacks fake192 'route replace throw 192.168.0.0/16 table 0x162'
has fake192 'route replace throw 10.0.0.0/8 table 0x162'

run_throw '192.168.1.1/24' fake19224
lacks fake19224 'route replace throw 192.168.0.0/16 table 0x162'
has fake19224 'route replace throw 10.0.0.0/8 table 0x162'

# /0 fully covers every throw entry: no throw routes are added.
run_throw '0.0.0.0/0' fakezero
test ! -s "$TMP/fakezero.log"

# raw0 means the fake-ip prefix is unknown: all seven throws must be added,
# matching fw-check's raw0 expectation (C2AB-01).
run_throw '0' fakeraw0
for cidr in 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16; do
	has fakeraw0 "route replace throw $cidr table 0x162"
done

# B2-02: leading-zero octets/prefixes are rejected by both fw-check and the
# helper (no overlap -> all seven throws added, fail-safe; fw-check status2).
run_throw '10.0.0.1/08' fake108z
has fake108z 'route replace throw 10.0.0.0/8 table 0x162'
has fake108z 'route replace throw 0.0.0.0/8 table 0x162'
run_throw '010.0.0.1/8' fake010
has fake010 'route replace throw 10.0.0.0/8 table 0x162'
run_throw '10.0.0.1/016' fake1016z
has fake1016z 'route replace throw 10.0.0.0/8 table 0x162'

# Direct shared-helper boundary checks.
cover_rc=0
(
	. "$TMP/init"
	ax6_proxy_throw_overlap '10.0.0.1/16' '10.0.0.0/8' || exit 1
	ax6_proxy_throw_overlap '10.0.0.1/8' '10.0.0.0/8' || exit 1
	ax6_proxy_throw_overlap '192.168.1.1/16' '192.168.0.0/16' || exit 1
	ax6_proxy_throw_overlap '192.168.1.1/24' '192.168.0.0/16' || exit 1
	ax6_proxy_throw_overlap '172.17.0.1/16' '172.16.0.0/12' || exit 1
	ax6_proxy_throw_overlap '198.18.0.1/16' '10.0.0.0/8' && exit 1
	ax6_proxy_throw_overlap '10.0.0.1/32' '10.0.1.0/24' && exit 1
	ax6_proxy_throw_overlap '0.0.0.0/0' '10.0.0.0/8' || exit 1
	ax6_proxy_throw_overlap 'bad' '10.0.0.0/8' && exit 1
	ax6_proxy_throw_overlap '0' '0.0.0.0/8' && exit 1
	ax6_proxy_throw_overlap '10.0.0.1/08' '10.0.0.0/8' && exit 1
	ax6_proxy_throw_overlap '010.0.0.1/8' '10.0.0.0/8' && exit 1
	ax6_proxy_throw_overlap '10.0.0.1/016' '10.0.0.0/8' && exit 1
	exit 0
) || cover_rc=$?
test "$cover_rc" -eq 0

echo 'test-openclash-throw-cidr: PASS'
