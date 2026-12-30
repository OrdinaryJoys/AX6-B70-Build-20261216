#!/bin/sh
set -eu

ROOT="$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/openclash-dns-health-test.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT HUP INT TERM
mkdir -p "$TMP/bin"
# Simulate an available WAN explicitly. A fully isolated guest has no route.
printf 'Iface\tDestination\tGateway\tFlags\nwan\t00000000\t0100A8C0\t0003\n' > "$TMP/wan"
export PROC_ROUTE_FILE="$TMP/wan"

cat > "$TMP/bin/uci" <<'EOF'
#!/bin/sh
case "$*" in
	'-q get openclash.config.enable') echo "${OC_ENABLED:-1}" ;;
	'-q get openclash.config.enable_redirect_dns') echo "${REDIRECT_MODE:-1}" ;;
	'-q get openclash.config.dns_port') echo 7874 ;;
	'-q get dhcp.@dnsmasq[0].server') echo "${DNSMASQ_SERVER:-127.0.0.1#7874}" ;;
	*) exit 1 ;;
esac
EOF

cat > "$TMP/bin/pidof" <<'EOF'
#!/bin/sh
[ "$1" = clash ] && echo "${CORE_PID:-1234}"
EOF

cat > "$TMP/bin/cut" <<'EOF'
#!/bin/sh
echo "${TEST_UPTIME:-1000}"
EOF

cat > "$TMP/probe" <<'EOF'
#!/bin/sh
[ "${PROBE_OK:-1}" = 1 ]
EOF

cat > "$TMP/openclash-init" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$RESTART_LOG"
[ "${RESTART_OK:-1}" = 1 ]
EOF

cat > "$TMP/bin/logger" <<'EOF'
#!/bin/sh
exit 0
EOF

chmod +x "$TMP/bin/"* "$TMP/probe" "$TMP/openclash-init"
export STATE_FILE="$TMP/state" PROBE_BIN="$TMP/probe"
export OPENCLASH_INIT="$TMP/openclash-init" RESTART_LOG="$TMP/restarts"
export STARTUP_GRACE=0 FAILURE_THRESHOLD=3 RESTART_COOLDOWN=300

TARGET="$ROOT/AX6-IPQ/files/usr/sbin/ax6-openclash-dns-health"
# Project only the event executable into this test's private directory.
[ "$(grep -Fc '/usr/sbin/ax6-guard-event dns ||' "$TARGET")" = 1 ] || exit 1
sed 's@/usr/sbin/ax6-guard-event dns@"$MOCK_EVENT" dns@' "$TARGET" > "$TMP/health"
! grep -Fq /usr/sbin/ax6-guard-event "$TMP/health" || exit 1
export MOCK_EVENT="$TMP/bin/guard-event" EVENT_LOG="$TMP/events"
cat > "$MOCK_EVENT" <<'EVENT'
#!/bin/sh
[ "$#" = 1 ] && [ "$1" = dns ] || exit 2
printf '%s\n' "$1" >> "$EVENT_LOG"
[ "${EVENT_OK:-1}" = 1 ]
EVENT
chmod 755 "$MOCK_EVENT" "$TMP/health"

run_health() {
	PATH="$TMP/bin:$PATH" "$TMP/health" --once
}

PROBE_OK=1 run_health
[ "$(cat "$STATE_FILE")" = '1234 1000 0 0' ]

if PROBE_OK=0 run_health; then exit 1; fi
if PROBE_OK=0 run_health; then exit 1; fi
[ ! -e "$RESTART_LOG" ]
if PROBE_OK=0 run_health; then exit 1; fi
[ "$(wc -l < "$EVENT_LOG" | tr -d ' ')" = 3 ]
grep -Fqx restart "$RESTART_LOG"
[ "$(cat "$STATE_FILE")" = '0 1000 0 1000' ]

# A new core PID preserves the cooldown and cannot trigger a restart storm.
: > "$RESTART_LOG"
CORE_PID=4321 TEST_UPTIME=1010 PROBE_OK=0 run_health || true
CORE_PID=4321 TEST_UPTIME=1011 PROBE_OK=0 run_health || true
CORE_PID=4321 TEST_UPTIME=1012 PROBE_OK=0 run_health || true
[ ! -s "$RESTART_LOG" ]

# A successful direct DNS query clears the failure counter.
CORE_PID=4321 TEST_UPTIME=1013 PROBE_OK=1 run_health
set -- $(cat "$STATE_FILE")
[ "$3" = 0 ]

# Disabled or non-owned DNS is never restarted.
: > "$RESTART_LOG"
OC_ENABLED=0 PROBE_OK=0 run_health
[ ! -e "$STATE_FILE" ]
[ ! -s "$RESTART_LOG" ]
OC_ENABLED=1 DNSMASQ_SERVER=1.1.1.1 PROBE_OK=0 run_health
[ ! -s "$RESTART_LOG" ]

# Probe mode exposes the real health result without changing state.
DNSMASQ_SERVER=127.0.0.1#7874 PROBE_OK=1 \
	PATH="$TMP/bin:$PATH" "$TMP/health" --probe
if DNSMASQ_SERVER=127.0.0.1#7874 PROBE_OK=0 \
	PATH="$TMP/bin:$PATH" "$TMP/health" --probe; then
	exit 1
fi

# RT-10: absent WAN default route must suppress the OpenClash restart.
printf 'Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n' \
	> "$TMP/route-no-default"
printf 'Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\nwan\t00000000\t0100A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n' \
	> "$TMP/route-default"
: > "$RESTART_LOG"
(
	STATE_FILE="$TMP/state-wan-none"
	PROC_ROUTE_FILE="$TMP/route-no-default"
	DNSMASQ_SERVER='127.0.0.1#7874'
	OC_ENABLED=1
	export STATE_FILE PROC_ROUTE_FILE DNSMASQ_SERVER OC_ENABLED
	for n in 2000 2001 2002; do
		CORE_PID=5555 TEST_UPTIME="$n" PROBE_OK=0 run_health || true
	done
)
[ ! -s "$RESTART_LOG" ] || {
	echo "RT-10: restart happened without a WAN default route" >&2
	exit 1
}

# With a WAN default route present, the third consecutive failure restarts.
(
	STATE_FILE="$TMP/state-wan-yes"
	PROC_ROUTE_FILE="$TMP/route-default"
	DNSMASQ_SERVER='127.0.0.1#7874'
	OC_ENABLED=1
	export STATE_FILE PROC_ROUTE_FILE DNSMASQ_SERVER OC_ENABLED
	for n in 3000 3001 3002; do
		CORE_PID=6666 TEST_UPTIME="$n" PROBE_OK=0 run_health || true
	done
)
grep -Fqx restart "$RESTART_LOG" || {
	echo "RT-10: restart missing despite present WAN default route" >&2
	exit 1
}

echo 'test-openclash-dns-health: PASS'

# The legacy all-or-nothing probe cannot detect a missing policy-domain probe.
sh "$ROOT/tests/test-openclash-dns-health-domains.sh"
