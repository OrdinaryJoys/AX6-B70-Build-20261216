#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
HELPER="$ROOT/.github/scripts/inject-openclash-pf04-watchdog-guard.sh"
TMP=$(mktemp -d "${TMPDIR:-/tmp}/openclash-pf04-watchdog.XXXXXX")
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

cat > "$TMP/watchdog" <<'FIXTURE'
#!/bin/sh
#wait for core start complete
while ( [ -n "$(unify_ps_pids "/etc/init.d/openclash")" ] )
do
   sleep 1
done >/dev/null 2>&1
#check the clash service status
FIXTURE
chmod 755 "$TMP/watchdog"
cp -p "$TMP/watchdog" "$TMP/watchdog.orig"
before_perm=$(ls -ld "$TMP/watchdog" | cut -c1-10)

"$HELPER" "$TMP/watchdog"
grep -Fq 'AX6 PF-04 R1' "$TMP/watchdog"
grep -Fq 'unify_ps_pids "/etc/rc.d/S99openclash"' "$TMP/watchdog"
grep -Fq 'ax6_wait_inits=0' "$TMP/watchdog"
after_perm=$(ls -ld "$TMP/watchdog" | cut -c1-10)
[ "$before_perm" = "$after_perm" ] || {
	echo "executable mode not preserved: $before_perm -> $after_perm" >&2
	exit 1
}
[ -x "$TMP/watchdog" ] || { echo "watchdog not executable after inject" >&2; exit 1; }
sh -n "$TMP/watchdog"
before=$(sha256sum "$TMP/watchdog")
"$HELPER" "$TMP/watchdog"
after=$(sha256sum "$TMP/watchdog")
[ "$before" = "$after" ] || { echo "not idempotent" >&2; exit 1; }

# Missing anchor: fail without touching the file.
printf '%s\n' '#!/bin/sh' 'echo nope' > "$TMP/missing"
cp -p "$TMP/missing" "$TMP/missing.orig"
if "$HELPER" "$TMP/missing" >/dev/null 2>&1; then
	echo "missing anchor unexpectedly accepted" >&2
	exit 1
fi
cmp -s "$TMP/missing" "$TMP/missing.orig" || { echo "missing anchor was modified" >&2; exit 1; }

echo "test-openclash-pf04-watchdog-guard: PASS"
