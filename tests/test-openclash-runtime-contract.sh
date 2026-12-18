#!/bin/sh
set -eu

ROOT="$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"
GATE="$ROOT/AX6-IPQ/scripts/check-openclash-runtime-contract.sh"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/openclash-contract-test.XXXXXX")"
cleanup_test() {
	status=$?
	trap - EXIT HUP INT TERM
	rm -rf "$TMP"
	exit "$status"
}
trap cleanup_test EXIT HUP INT TERM

cat > "$TMP/openclash-good" <<'EOF'
change_dnsmasq() {
    uci -q add_list dhcp.@dnsmasq[0].server=127.0.0.1#"$dns_port"
    uci -q set dhcp.@dnsmasq[0].noresolv=1
    uci -q del_list dhcp.@dnsmasq[0].server="127.0.0.1#$dns_port"
}
revert_dnsmasq() {
    uci -q set dhcp.@dnsmasq[0].noresolv=0
}
# AX6 IPv6 TUN startup guard v1
# AX6 reload serialization v1
ax6_publish_effective_state
ax6_apply_lock_acquire
# AX6 state generation v1
fw4_has_dns_hijack_rule() {
    :
}
/usr/bin/ax6-openclash-zerotier-bypass --apply
ax6_reload_reassert_tun_policy()
{
   :
}
start_run_core()
{
# AX6: avoid copying the immutable ROM core into overlayfs for metadata-only changes.
   if [ -e "$meta_core_path" ] &&
      [ "$(ls -ln "$meta_core_path" 2>/dev/null | awk '{ print $3 ":" $4 }')" != "0:0" ]; then
      chown root:root "$CLASH"
   fi
}
EOF

"$GATE" "$TMP/openclash-good" > "$TMP/good.log"
grep -Fq 'runtime contract gate: PASS' "$TMP/good.log"

sed '/del_list dhcp.*dns_port/d' "$TMP/openclash-good" > "$TMP/no-cleanup"
if "$GATE" "$TMP/no-cleanup" > "$TMP/no-cleanup.log" 2>&1; then
    echo 'runtime contract gate accepted missing dnsmasq cleanup' >&2
    exit 1
fi
grep -Fq 'disabled-mode residual redirect cleanup' "$TMP/no-cleanup.log"

sed '/ax6-openclash-zerotier-bypass/d' "$TMP/openclash-good" > "$TMP/no-hook"
if "$GATE" "$TMP/no-hook" > "$TMP/no-hook.log" 2>&1; then
    echo 'runtime contract gate accepted missing ZeroTier bypass hook' >&2
    exit 1
fi
grep -Fq 'AX6 ZeroTier self-proxy bypass hook' "$TMP/no-hook.log"

sed '/avoid copying the immutable ROM core/d' "$TMP/openclash-good" > "$TMP/no-core-guard"
if "$GATE" "$TMP/no-core-guard" > "$TMP/no-core-guard.log" 2>&1; then
    echo 'runtime contract gate accepted missing ROM core guard' >&2
    exit 1
fi
grep -Fq 'AX6 ROM core copy-up guard' "$TMP/no-core-guard.log"

sed '/^      chown root:root/ s/^      /   /' \
    "$TMP/openclash-good" > "$TMP/unconditional-core-chown"
if "$GATE" "$TMP/unconditional-core-chown" > "$TMP/unconditional-core-chown.log" 2>&1; then
    echo 'runtime contract gate accepted unconditional start_run_core chown' >&2
    exit 1
fi
grep -Fq 'unconditional start_run_core chown' "$TMP/unconditional-core-chown.log"

sed '/ax6_reload_reassert_tun_policy/d' "$TMP/openclash-good" > "$TMP/no-v6-reload"
if "$GATE" "$TMP/no-v6-reload" > "$TMP/no-v6-reload.log" 2>&1; then
    echo 'runtime contract gate accepted missing TUN reload helper' >&2
    exit 1
fi
grep -Fq 'AX6 TUN reload policy reassert' "$TMP/no-v6-reload.log"

sed '/AX6 IPv6 TUN startup guard v1/d' "$TMP/openclash-good" > "$TMP/no-startup-guard"
if "$GATE" "$TMP/no-startup-guard" > "$TMP/no-startup-guard.log" 2>&1; then
    echo 'runtime contract gate accepted missing IPv6 startup guard' >&2
    exit 1
fi
grep -Fq 'AX6 IPv6 TUN startup guard' "$TMP/no-startup-guard.log"

sed '/AX6 reload serialization v1/d' "$TMP/openclash-good" > "$TMP/no-reload-lock"
if "$GATE" "$TMP/no-reload-lock" > "$TMP/no-reload-lock.log" 2>&1; then
    echo 'runtime contract gate accepted missing reload lock' >&2
    exit 1
fi
grep -Fq 'AX6 reload serialization' "$TMP/no-reload-lock.log"

sed '/^ax6_apply_lock_acquire$/d' "$TMP/openclash-good" > "$TMP/no-apply-lock"
if "$GATE" "$TMP/no-apply-lock" > "$TMP/no-apply-lock.log" 2>&1; then
    echo 'runtime contract gate accepted missing apply lock helper' >&2
    exit 1
fi
grep -Fq 'AX6 apply serialization' "$TMP/no-apply-lock.log"

sed '/^ax6_publish_effective_state$/d' "$TMP/openclash-good" > "$TMP/no-effective-state"
if "$GATE" "$TMP/no-effective-state" > "$TMP/no-effective-state.log" 2>&1; then
    echo 'runtime contract gate accepted missing effective state publisher' >&2
    exit 1
fi
grep -Fq 'AX6 effective state publisher' "$TMP/no-effective-state.log"

sed '/^# AX6 state generation v1$/d' "$TMP/openclash-good" > "$TMP/no-state-gen"
if "$GATE" "$TMP/no-state-gen" > "$TMP/no-state-gen.log" 2>&1; then
    echo 'runtime contract gate accepted missing state generation marker' >&2
    exit 1
fi
grep -Fq 'AX6 effective state generation' "$TMP/no-state-gen.log"

echo 'test-openclash-runtime-contract: PASS'
