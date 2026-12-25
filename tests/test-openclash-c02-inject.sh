#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
HELPER="$ROOT/.github/scripts/inject-openclash-c02-reload-budget.sh"
TMP=$(mktemp -d "${TMPDIR:-/tmp}/openclash-c02-inject.XXXXXX")
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

cat > "$TMP/openclash" <<'FIXTURE'
#!/bin/sh
set_firewall() {
mkdir -p /var/etc
cat > "/var/etc/openclash.include" <<-EOF
/etc/init.d/openclash reload "firewall"
EOF
}
revert_firewall()
{
   rm -rf /var/etc/openclash.include

   ip rule del fwmark "$PROXY_FWMARK" table "$PROXY_ROUTE_TABLE"
}
stop_service() {
      revert_firewall

      LOG_OUT "Step 3: Close The OpenClash Services..."
}
FIXTURE
chmod 755 "$TMP/openclash"
before=$(sha256sum "$TMP/openclash" | cut -d' ' -f1)
before_perm=$(ls -ld "$TMP/openclash" | cut -c1-10)

"$HELPER" "$TMP/openclash"
grep -Fq '# AX6 C-02 A+C test: atomic include write' "$TMP/openclash"
grep -Fq 'AX6_APPLY_LOCK_TRIES=45 /etc/init.d/openclash reload "firewall"' "$TMP/openclash"
grep -Fq 'rm -f /var/etc/openclash.include' "$TMP/openclash"
if grep -Fq 'rm -rf /var/etc/openclash.include' "$TMP/openclash"; then
	echo "revert_firewall still removes include" >&2
	exit 1
fi
sh -n "$TMP/openclash"
[ "$(ls -ld "$TMP/openclash" | cut -c1-10)" = "$before_perm" ] || {
	echo "mode changed by injector" >&2
	exit 1
}

after=$(sha256sum "$TMP/openclash" | cut -d' ' -f1)
[ "$after" != "$before" ] || { echo "injector did not change fixture" >&2; exit 1; }
"$HELPER" "$TMP/openclash"
[ "$(sha256sum "$TMP/openclash" | cut -d' ' -f1)" = "$after" ] || {
	echo "injector is not idempotent" >&2
	exit 1
}
ls "$TMP"/openclash.ax6c02.* >/dev/null 2>&1 && {
	echo "temp file leaked" >&2
	exit 1
}

# Missing anchor must fail without modifying the file.
printf '%s\n' '#!/bin/sh' 'echo no C-02 anchors' > "$TMP/missing"
cp -p "$TMP/missing" "$TMP/missing.orig"
if "$HELPER" "$TMP/missing" >/dev/null 2>&1; then
	echo "missing anchor unexpectedly accepted" >&2
	exit 1
fi
cmp -s "$TMP/missing" "$TMP/missing.orig" || { echo "missing anchor was modified" >&2; exit 1; }

echo "test-openclash-c02-inject: PASS"
