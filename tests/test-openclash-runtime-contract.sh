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
AX6_NET_APPLY_LOCK_HELD="${ax6_apply_lock_held:-0}" /usr/bin/ax6-openclash-zerotier-bypass || true
# AX6 shared lock path /var/lock/ax6-net-apply.lock
nft add rule inet fw4 openclash_output_v6 ip6 nexthdr {tcp} ip6 daddr { "$fakeip_range6" } counter redirect to "$proxy_port"
   wan_ip6s=$(ifconfig 2>/dev/null | awk '/^[^[:space:]]/ { iface=$1 } /inet6 addr/ && iface !~ /^utun/ { print $3 }' 2>/dev/null)
      ( ax6_close_fd_if_open 8; ax6_close_fd_if_open 9; ax6_close_fd_if_open 1000; /usr/share/openclash/openclash.sh "$RAW_CONFIG_FILE" ) &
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

# RT-09: missing or wrong-chain IPv6 fake-ip redirect is rejected.
sed '/openclash_output_v6 ip6 nexthdr/d' "$TMP/openclash-good" > "$TMP/no-rt09-v6"
if "$GATE" "$TMP/no-rt09-v6" > "$TMP/no-rt09-v6.log" 2>&1; then
    echo 'runtime contract gate accepted missing RT-09 IPv6 fake-ip rule' >&2
    exit 1
fi
grep -Fq 'AX6 RT-09 IPv6 fake-ip redirect chain' "$TMP/no-rt09-v6.log"

{ cat "$TMP/openclash-good"; printf '%s\n' 'nft add rule inet fw4 openclash_output ip6 nexthdr {tcp} ip6 daddr { "$fakeip_range6" } counter redirect to "$proxy_port"'; } > "$TMP/old-rt09-v6"
if "$GATE" "$TMP/old-rt09-v6" > "$TMP/old-rt09-v6.log" 2>&1; then
    echo 'runtime contract gate accepted IPv6 fake-ip rule on IPv4 openclash_output' >&2
    exit 1
fi
grep -Fq 'still has the IPv6 fake-ip redirect on openclash_output' "$TMP/old-rt09-v6.log"

# RT-09: the old all-ifconfig source for @localnetwork6 is rejected even when
# the utun filter marker text remains elsewhere.
{
    grep -v '^   wan_ip6s=' "$TMP/openclash-good"
    cat <<'EOF'
# stale marker text: iface !~ /^utun/
   wan_ip6s=$(ifconfig | grep 'inet6 addr' | awk '{print $3}' 2>/dev/null)
EOF
} > "$TMP/old-wan-rt09"
if "$GATE" "$TMP/old-wan-rt09" > "$TMP/old-wan-rt09.log" 2>&1; then
    echo 'runtime contract gate accepted old all-ifconfig @localnetwork6 source' >&2
    exit 1
fi
grep -Fq 'still builds localnetwork6 from every ifconfig inet6 addr' "$TMP/old-wan-rt09.log"

# RT-13: missing fd-closing form and duplicate subscription dispatch are rejected.
sed '/( ax6_close_fd_if_open 8; ax6_close_fd_if_open 9; ax6_close_fd_if_open 1000;/d' "$TMP/openclash-good" > "$TMP/no-rt13-fd"
if "$GATE" "$TMP/no-rt13-fd" > "$TMP/no-rt13-fd.log" 2>&1; then
    echo 'runtime contract gate accepted subscription dispatch without fd close' >&2
    exit 1
fi
grep -Fq 'AX6 RT-13 config_choose background fd close' "$TMP/no-rt13-fd.log"

{ cat "$TMP/openclash-good"; printf '%s\n' '      ( ax6_close_fd_if_open 8; ax6_close_fd_if_open 9; ax6_close_fd_if_open 1000; /usr/share/openclash/openclash.sh "$RAW_CONFIG_FILE" ) &'; } > "$TMP/dup-rt13"
if "$GATE" "$TMP/dup-rt13" > "$TMP/dup-rt13.log" 2>&1; then
    echo 'runtime contract gate accepted duplicate subscription dispatch' >&2
    exit 1
fi
grep -Fq '2 subscription dispatches' "$TMP/dup-rt13.log"

# RT-08: the set_firewall -> bypass lock-holder marker is required.
sed '/^AX6_NET_APPLY_LOCK_HELD=/d' "$TMP/openclash-good" > "$TMP/no-rt08-marker"
if "$GATE" "$TMP/no-rt08-marker" > "$TMP/no-rt08-marker.log" 2>&1; then
    echo 'runtime contract gate accepted bypass without RT-08 lock-holder marker' >&2
    exit 1
fi
grep -Fq 'AX6 RT-08 lock-holder marker to ZeroTier bypass' "$TMP/no-rt08-marker.log"

echo 'test-openclash-runtime-contract: PASS'
