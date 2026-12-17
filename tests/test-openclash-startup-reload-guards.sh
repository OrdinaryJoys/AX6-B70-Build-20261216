#!/bin/sh
# AX6 B76 startup/reload guards injector test.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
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
reload_service()
{
   get_config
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
grep -Fq 'if [ -n "$en_mode_tun" ] || { [ "$ipv6_enable" = "1" ] && { [ "$ipv6_mode" -eq 2 ] || [ "$ipv6_mode" -eq 3 ]; }; }; then' "$TMP/target"
grep -Fq 'if [ "$ipv6_enable" = "1" ] && { [ "$ipv6_mode" -eq 2 ] || [ "$ipv6_mode" -eq 3 ]; }; then' "$TMP/target"
grep -Fq 'exec 9>>/tmp/ax6-openclash-reload.lock' "$TMP/target"
grep -Fq 'while ! flock -n 9; do' "$TMP/target"
grep -Fq 'AX6 reload lock timeout after 120s' "$TMP/target"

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

echo "test-openclash-startup-reload-guards: PASS"
