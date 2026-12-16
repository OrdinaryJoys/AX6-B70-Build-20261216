#!/bin/sh
# AX6 IPv6 TUN reload-policy injector test.
# Verifies the injector restores IPv6 TUN policy state after both R-11 v2
# reload branches, is idempotent, passes the runtime marker check, and fails
# closed without modifying the input on structural drift.

set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
HELPER="$ROOT/.github/scripts/inject-openclash-v6-tun-reload-fix.py"
TMP=$(mktemp -d "${TMPDIR:-/tmp}/openclash-v6-tun.XXXXXX")
cleanup_test() {
	status=$?
	trap - EXIT HUP INT TERM
	rm -rf "$TMP"
	exit "$status"
}
trap cleanup_test EXIT HUP INT TERM

cat > "$TMP/upstream" <<'FIXTURE'
#!/bin/sh
start_service()
{
   ax6_proxy_apply_firewall || return $?
}
reload_service()
{
   get_config
   if pidof clash >/dev/null && [ "$enable" == "1" ] && [ "$1" == "firewall" ]; then
      revert_firewall
      ax6_proxy_apply_firewall || return $?
   fi
   if pidof clash >/dev/null && [ "$enable" == "1" ] && [ "$1" == "manual" ]; then
      revert_firewall
      ax6_proxy_apply_firewall || return $?
   fi
   if pidof clash >/dev/null && [ "$enable" == "1" ] && [ "$1" == "revert" ]; then
      revert_firewall
   fi
}
boot()
{
   :
}
FIXTURE

cp "$TMP/upstream" "$TMP/target"

# Unpatched input must not pass check.
if python3 "$HELPER" check "$TMP/target" >/dev/null 2>&1; then
	echo "test-openclash-v6: unpatched input unexpectedly passed check" >&2
	exit 1
fi

before_apply=$(grep -Fc '      ax6_proxy_apply_firewall || return $?' "$TMP/target")
python3 "$HELPER" apply "$TMP/target"
python3 "$HELPER" check "$TMP/target"

# Exactly one helper definition/call pair in each reload branch.
test "$(grep -Fc '# AX6 IPv6 TUN policy reassert v1 begin' "$TMP/target")" -eq 1
test "$(grep -Fc '# AX6 IPv6 TUN policy reassert v1 end' "$TMP/target")" -eq 1
test "$(grep -Fc 'ax6_reload_reassert_ipv6_tun_policy()' "$TMP/target")" -eq 1
test "$(grep -Fc '      ax6_reload_reassert_ipv6_tun_policy || return $?' "$TMP/target")" -eq 2
test "$(grep -Fc '      ax6_proxy_apply_firewall || return $?' "$TMP/target")" -eq "$before_apply"
sh -n "$TMP/target"

# Helper definition must precede reload_service().
helper_line=$(grep -nF 'ax6_reload_reassert_ipv6_tun_policy()' "$TMP/target" | cut -d: -f1 | head -1)
reload_line=$(grep -nF 'reload_service()' "$TMP/target" | cut -d: -f1 | head -1)
[ "$helper_line" -lt "$reload_line" ]

# Idempotent: second apply must be a no-op and keep the exact bytes.
sha_before=$(sha256sum "$TMP/target" | cut -d' ' -f1)
python3 "$HELPER" apply "$TMP/target" >/dev/null
sha_after=$(sha256sum "$TMP/target" | cut -d' ' -f1)
[ "$sha_before" = "$sha_after" ]
python3 "$HELPER" check "$TMP/target" >/dev/null

# Drift: one reload apply anchor removed -> fail hard and leave file untouched.
awk '/^      ax6_proxy_apply_firewall \|\| return \$\?$/ {n++; if (n == 2) next} {print}' \
	"$TMP/upstream" > "$TMP/drift-apply"
cp "$TMP/drift-apply" "$TMP/drift-expected"
if python3 "$HELPER" apply "$TMP/drift-apply" >/dev/null 2>&1; then
	echo "test-openclash-v6: drifted apply anchor unexpectedly accepted" >&2
	exit 1
fi
cmp -s "$TMP/drift-apply" "$TMP/drift-expected" || {
	echo "test-openclash-v6: drifted input was modified on failure" >&2
	exit 1
}

# Drift: reload_service header renamed -> fail hard and do not modify.
sed 's/^reload_service()$/reload_service_renamed()/' "$TMP/upstream" > "$TMP/drift-fn"
cp "$TMP/drift-fn" "$TMP/drift-fn-expected"
if python3 "$HELPER" apply "$TMP/drift-fn" >/dev/null 2>&1; then
	echo "test-openclash-v6: renamed reload_service unexpectedly accepted" >&2
	exit 1
fi
cmp -s "$TMP/drift-fn" "$TMP/drift-fn-expected" || {
	echo "test-openclash-v6: renamed input was modified on failure" >&2
	exit 1
}

# Partial marker without helper body must fail check and must not be accepted.
sed 's/^reload_service()$/# AX6 IPv6 TUN policy reassert v1 begin\nreload_service()/' \
	"$TMP/upstream" > "$TMP/partial"
if python3 "$HELPER" check "$TMP/partial" >/dev/null 2>&1; then
	echo "test-openclash-v6: partial marker unexpectedly passed check" >&2
	exit 1
fi

echo "test-openclash-v6-tun-reload-fix: PASS"
