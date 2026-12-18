#!/bin/sh
set -eu

init_script="${1:-}"
[ -n "$init_script" ] && [ -r "$init_script" ] || {
    echo "usage: $0 <OpenClash init script>" >&2
    exit 64
}

require_fixed() {
    description="$1"
    pattern="$2"
    grep -Fq "$pattern" "$init_script" || {
        echo "OpenClash runtime contract missing: $description" >&2
        exit 1
    }
}

require_fixed "dnsmasq redirect function" 'change_dnsmasq()'
require_fixed "dnsmasq revert function" 'revert_dnsmasq()'
# shellcheck disable=SC2016 # Match upstream's literal shell expression.
require_fixed "local DNS upstream" 'uci -q add_list dhcp.@dnsmasq[0].server=127.0.0.1#"$dns_port"'
require_fixed "redirect noresolv ownership" 'uci -q set dhcp.@dnsmasq[0].noresolv=1'
# shellcheck disable=SC2016 # Match upstream's literal shell expression.
require_fixed "disabled-mode residual redirect cleanup" 'uci -q del_list dhcp.@dnsmasq[0].server="127.0.0.1#$dns_port"'
require_fixed "dnsmasq noresolv restoration" 'uci -q set dhcp.@dnsmasq[0].noresolv=0'
require_fixed "fw4 DNS hijack family check" 'fw4_has_dns_hijack_rule()'
require_fixed "AX6 ZeroTier self-proxy bypass hook" '/usr/bin/ax6-openclash-zerotier-bypass'
require_fixed "AX6 ROM core copy-up guard" '# AX6: avoid copying the immutable ROM core into overlayfs for metadata-only changes.'
require_fixed "resolved core ownership probe" 'ls -ln "$meta_core_path"'
require_fixed "AX6 TUN reload policy reassert" 'ax6_reload_reassert_tun_policy'
require_fixed "AX6 IPv6 TUN startup guard" 'AX6 IPv6 TUN startup guard v1'
require_fixed "AX6 reload serialization" 'AX6 reload serialization v1'
require_fixed "AX6 effective state publisher" 'ax6_publish_effective_state'
require_fixed "AX6 apply serialization" 'ax6_apply_lock_acquire'
require_fixed "AX6 effective state generation" 'AX6 state generation v1'
# RT-08: the shared net-apply flock and the set_firewall -> bypass holder marker.
require_fixed "AX6 shared net apply lock path" '/var/lock/ax6-net-apply.lock'
require_fixed "AX6 RT-08 lock-holder marker to ZeroTier bypass" 'AX6_NET_APPLY_LOCK_HELD="${ax6_apply_lock_held:-0}" /usr/bin/ax6-openclash-zerotier-bypass'
# RT-09: IPv6 fake-ip redirect targets openclash_output_v6; utun is not in @localnetwork6.
require_fixed "AX6 RT-09 IPv6 fake-ip redirect chain" 'nft add rule inet fw4 openclash_output_v6 ip6 nexthdr {tcp} ip6 daddr { "$fakeip_range6" } counter redirect to "$proxy_port"'
require_fixed "AX6 RT-09 utun @localnetwork6 exclusion" 'iface !~ /^utun/'
# RT-13: close apply(8)/reload(9)/procd_lock(1000) in the background subscription child.
require_fixed "AX6 RT-13 config_choose background fd close" '( ax6_close_fd_if_open 8; ax6_close_fd_if_open 9; ax6_close_fd_if_open 1000; /usr/share/openclash/openclash.sh "$RAW_CONFIG_FILE" ) &'

# shellcheck disable=SC2016 # Match upstream's literal shell expression.
local_upstream_count="$(grep -Fc 'uci -q add_list dhcp.@dnsmasq[0].server=127.0.0.1#"$dns_port"' "$init_script")"
[ "$local_upstream_count" -eq 1 ] || {
    echo "OpenClash runtime contract has $local_upstream_count local DNS upstream writers; expected exactly one" >&2
    exit 1
}

if awk '
    /^[[:alnum:]_]+\(\)([[:space:]]*\{)?[[:space:]]*$/ {
        if ($0 ~ /^start_run_core\(\)([[:space:]]*\{)?[[:space:]]*$/) in_start = 1
        else if (in_start) in_start = 0
    }
    in_start && $0 == "   chown root:root \"$CLASH\"" { bad++ }
    END { exit bad ? 0 : 1 }
' "$init_script"; then
    echo "OpenClash runtime contract still has an unconditional start_run_core chown" >&2
    exit 1
fi

# RT-09: no IPv6 fake-ip redirect may remain on the IPv4-only openclash_output chain.
if grep -Fq 'nft add rule inet fw4 openclash_output ip6 nexthdr' "$init_script"; then
    echo "OpenClash runtime contract still has the IPv6 fake-ip redirect on openclash_output" >&2
    exit 1
fi
# RT-09: @localnetwork6 must no longer be built from every ifconfig inet6 addr.
if grep -Fq "ifconfig | grep 'inet6 addr' | awk '{print \$3}'" "$init_script"; then
    echo "OpenClash runtime contract still builds localnetwork6 from every ifconfig inet6 addr" >&2
    exit 1
fi
# RT-13: exactly one background subscription dispatch, with fds 8/9/1000 closed.
subscription_dispatch_count=$(grep -Fc '/usr/share/openclash/openclash.sh "$RAW_CONFIG_FILE"' "$init_script")
[ "$subscription_dispatch_count" -eq 1 ] || {
    echo "OpenClash runtime contract has $subscription_dispatch_count subscription dispatches; expected exactly one" >&2
    exit 1
}

echo "OpenClash runtime contract gate: PASS"
