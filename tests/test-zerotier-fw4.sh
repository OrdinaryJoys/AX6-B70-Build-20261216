#!/bin/sh
set -eu
ROOT="$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="$(mktemp -d "/tmp/zerotier-fw4-test.XXXXXX")"
cleanup_test() {
    status=$?
    trap - EXIT HUP INT TERM
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup_test EXIT HUP INT TERM
mkdir -p "$TMP/bin"
cat > "$TMP/bin/reconciler" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$RECONCILER_LOG"
exit "${APPLY_RC:-0}"
EOF
cat > "$TMP/bin/uci" <<'EOF'
#!/bin/sh
[ "$*" = "-q get zerotier.global.enabled" ] || exit 1
printf '%s\n' "${STATE:-1}"
exit "${UCI_RC:-0}"
EOF
cat > "$TMP/bin/zerotier-cli" <<'EOF'
#!/bin/sh
[ "$*" = "-j info" ] || exit 1
printf '%s\n' info >> "$RECONCILER_LOG.calls"
exit "${INFO_RC:-0}"
EOF
cat > "$TMP/bin/sleep" <<'EOF'
#!/bin/sh
[ "$*" = 1 ]
EOF
chmod +x "$TMP/bin/"*
export RECONCILER_LOG="$TMP/reconciler.log"
export PATH="$TMP/bin:$PATH"
export RECONCILER="$TMP/bin/missing"
src="$ROOT/AX6-IPQ/files/usr/bin/zerotier-fw4"
test "$(grep -Fxc 'RECONCILER=/usr/sbin/ax6-zerotier-reconcile' "$src")" = 1
# Change only a copy in the fixture. Production cannot use an environment
# variable to replace its privileged provider.
sed "s#^RECONCILER=/usr/sbin/ax6-zerotier-reconcile\$#RECONCILER=$TMP/bin/reconciler#" "$src" > "$TMP/fw4"
deny() {
    if sh "$TMP/fw4" "$@"; then
        echo 'unexpected success' >&2
        exit 1
    fi
}
sh "$TMP/fw4" -i ztmock0
sh "$TMP/fw4" -s
STATE=0 sh "$TMP/fw4" -s
[ "$(grep -Fxc -- '--once' "$RECONCILER_LOG")" -eq 2 ]
deny
deny -i
deny -s ztmock0
deny -i zt12345678901234
deny -i other
deny -i 'zt-not valid'
( UCI_RC=1 deny -s )
( STATE=x deny -s )
( INFO_RC=1 deny -s )
[ "$(wc -l < "$RECONCILER_LOG.calls")" -eq 8 ]
[ "$(wc -l < "$RECONCILER_LOG")" -eq 2 ]
( APPLY_RC=1 deny -s )
[ "$(grep -Fxc -- '--once' "$RECONCILER_LOG")" -eq 3 ]
rm "$TMP/bin/reconciler"
deny -s
echo 'test-zerotier-fw4: PASS'
