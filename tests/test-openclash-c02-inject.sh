#!/bin/sh
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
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
stop_service()
{
   get_config
   ax6_stop_state_rc=$?
      revert_firewall

      LOG_OUT "Step 3: Close The OpenClash Services..."
      procd_kill "openclash" "openclash"
      for i in $(seq 1 10); do
         procd_running "openclash" >/dev/null && sleep 1 || break
      done
      LOG_OUT "Step 5: Delete OpenClash Residue File..."
      LOG_TIP "OpenClash Already Stop!"

   echo "OpenClash Already Stop!"

   # rc.common's stop() deletes the procd service right after this function and answers
   procd_close_service "set"
   return "$ax6_stop_state_rc"
}
rate_fixture() {
   MAX_RELOAD=10
      RELOAD_COUNT=$(grep "Reload OpenClash Firewall Rules...$" "$LOG_FILE" | awk '{print $1" "$2}' | while read t; do
         TS=$(date -d "$t" +%s 2>/dev/null)
         [ -n "$TS" ] && [ $((NOW_TS - TS)) -le 300 ] && echo 1
      done | wc -l)
      if [ "$RELOAD_COUNT" -ge "$MAX_RELOAD" ]; then
         return 1
      fi
}
FIXTURE
chmod 755 "$TMP/openclash"
before=$(sha256sum "$TMP/openclash" | cut -d' ' -f1)
before_perm=$(ls -ld "$TMP/openclash" | cut -c1-10)

"$HELPER" "$TMP/openclash"
grep -Fq '# AX6 C-02: publish a complete include' "$TMP/openclash"
grep -Fq 'exec /etc/init.d/openclash reload "firewall"' "$TMP/openclash"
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

# Run the generated include in a private tree with an inert init replacement.
mkdir "$TMP/out"
printf '123.99 321.20\n' > "$TMP/uptime"
cat > "$TMP/dummy" <<'EOF'
#!/bin/sh
echo "$AX6_FW4_STARTED $AX6_APPLY_LOCK_TRIES $*"
exit 37
EOF
chmod +x "$TMP/dummy"
sed -e "s|/var/etc|$TMP/out|g" -e "s|/proc/uptime|$TMP/uptime|g" \
    -e "s|/etc/init.d/openclash|$TMP/dummy|g" "$TMP/openclash" > "$TMP/init"
sh -c '. "$1"; set_firewall' stub "$TMP/init"
rc=0
sh "$TMP/out/openclash.include" > "$TMP/result" || rc=$?
[ "$rc" = 37 ] && grep -qx '123 45 reload firewall' "$TMP/result" || exit 1
printf 'prior\n' > "$TMP/out/openclash.include"
for tool in mv cat mktemp; do
	if sh -c '
		. "$1"
		case $2 in
			mv) mv() { return 1; } ;;
			cat) cat() { return 1; } ;;
			mktemp) mktemp() { return 1; } ;;
		esac
		set_firewall
	' stub "$TMP/init" "$tool"; then
		echo "ignored $tool failure" >&2
		exit 1
	fi
	grep -qx prior "$TMP/out/openclash.include"
	[ -z "$(find "$TMP/out" -name '.openclash.include.*' -print)" ] || exit 1
done
sed 's|exec /etc/init.d/openclash|false|' "$TMP/openclash" > "$TMP/partial"
cp "$TMP/partial" "$TMP/orig"
if "$HELPER" "$TMP/partial" >/dev/null 2>&1; then
	echo "partial C-02 unexpectedly accepted" >&2
	exit 1
fi
cmp -s "$TMP/partial" "$TMP/orig"

# Stop must finish cleanup and report the earliest probed failure.
for spec in '0 0 1 1 0' '0 37 1 1 37' '0 0 0 1 1' '0 0 1 0 1' '0 0 1 127 1' '39 37 0 0 39'; do
	set -- $spec
	rc=0
	sh -c '
		. "$1"
		CONFIG=$2 REMOVE=$3 RUNNING=$4 PIDRC=$5
		LOG_OUT() { :; }
		LOG_WARN() { :; }
		LOG_TIP() { echo early; }
		get_config() { return "$CONFIG"; }
		revert_firewall() { :; }
		rm() { return "$REMOVE"; }
		procd_kill() { return 31; }
		procd_running() { return "$RUNNING"; }
		pidof() { return "$PIDRC"; }
		sleep() { :; }
		procd_close_service() { echo close; }
		stop_service
	' stub "$TMP/init" "$1" "$2" "$3" "$4" > "$TMP/stopped" || rc=$?
	[ "$rc" = "$5" ] && [ "$(cat "$TMP/stopped")" = close ] || exit 1
done

# The counter is a threshold, never an unbounded telemetry field.
printf '%s\n' 'echo "$RELOAD_COUNT"' >> "$TMP/openclash"
if "$HELPER" "$TMP/openclash" >/dev/null 2>&1; then
    echo "unexpected rate consumer accepted" >&2
    exit 1
fi
echo "test-openclash-c02-inject: PASS"
