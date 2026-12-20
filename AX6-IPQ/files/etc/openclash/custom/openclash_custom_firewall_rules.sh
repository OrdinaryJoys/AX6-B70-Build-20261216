#!/bin/sh
# AX6 RT-06 custom firewall hardening v2 (FW-P1-1 nft-quoted comments + dedup fix)
ax6_zt_ports_csv() {
  local info p1 p2 p3 map p ports="9993" seen=","
  if command -v zerotier-cli >/dev/null 2>&1 && command -v jsonfilter >/dev/null 2>&1; then
    info=$(zerotier-cli -j info 2>/dev/null | jsonfilter -qe '@.config.settings' 2>/dev/null)
    p1=$(printf '%s\n' "$info" | jsonfilter -qe '@.primaryPort' 2>/dev/null)
    p2=$(printf '%s\n' "$info" | jsonfilter -qe '@.secondaryPort' 2>/dev/null)
    map=$(printf '%s\n' "$info" | jsonfilter -qe '@.portMappingEnabled' 2>/dev/null)
    case "$map" in
      true|1) p3=$(printf '%s\n' "$info" | jsonfilter -qe '@.tertiaryPort' 2>/dev/null) ;;
      *) p3="" ;;
    esac
    ports=""
    seen=","
    for p in "$p1" "$p2" "$p3" 9993; do
      case "$p" in ''|*[!0-9]*) continue ;; esac
      [ "$p" -ge 1 ] && [ "$p" -le 65535 ] || continue
      case "$seen" in *",$p,"*) continue ;; esac
      seen="${seen}${p},"
      ports="${ports:+$ports, }$p"
    done
  fi
  printf '%s\n' "${ports:-9993}"
}
AX6_ZT_PORTS="$(ax6_zt_ports_csv)"
AX6_FAKEIP4="${AX6_FAKEIP4:-198.18.0.0/16}"
AX6_FAKEIP6="${AX6_FAKEIP6:-fdfe:dcba:9876::/64}"
for ip in 23.224.185.82 37.77.86.34 37.77.86.138 74.113.236.194; do
  nft list chain inet fw4 dstnat 2>/dev/null | grep -q "ip daddr $ip" || \
    nft insert rule inet fw4 dstnat ip daddr $ip counter return comment \"OpenClash AX6_CUSTOM_DSTNAT_BYPASS\"
  if nft list chain inet fw4 openclash_output >/dev/null 2>&1; then
    nft list chain inet fw4 openclash_output 2>/dev/null | grep -q "ip daddr $ip" || \
      nft insert rule inet fw4 openclash_output ip daddr $ip counter return comment \"OpenClash AX6_CUSTOM_OUTPUT_BYPASS\"
  fi
done

# AX6 ZeroTier LAN UDP pre-TPROXY bypass (root-cause fix for LAN ZT being
# misrouted to the US proxy and for mihomo listenLocalConn port conflicts).
# Bypass both directions of ZT ports: controller/peer random destination ports
# with sport 9993, and peer destination port 9993 from arbitrary LAN source ports.
for proto in ipv4 ipv6; do
  nft list chain inet fw4 mangle_prerouting 2>/dev/null | grep "AX6_ZT_LAN_UDP_SPORT_BYPASS" | grep -q "meta nfproto $proto" || \
    nft insert rule inet fw4 mangle_prerouting iifname "br-lan" meta nfproto "$proto" udp sport "{ $AX6_ZT_PORTS }" counter accept comment \"OpenClash AX6_ZT_LAN_UDP_SPORT_BYPASS\"
  nft list chain inet fw4 mangle_prerouting 2>/dev/null | grep "AX6_ZT_LAN_UDP_DPORT_BYPASS" | grep -q "meta nfproto $proto" || \
    nft insert rule inet fw4 mangle_prerouting iifname "br-lan" meta nfproto "$proto" udp dport "{ $AX6_ZT_PORTS }" counter accept comment \"OpenClash AX6_ZT_LAN_UDP_DPORT_BYPASS\"
done

# AX6 ZeroTier LAN UDP destination bypass: LAN ZT clients also use ephemeral
# source ports (e.g. 32472/40546/42937/59869) to reach ZT controller/planets
# and NAT/proxy-node endpoints at 142.202.240.66/.67/.70. Those must not be
# TPROXY'd to mihomo; router-originated Hysteria2 tunnel traffic is not br-lan
# and remains unaffected.
ZT_DESTS="142.202.240.66,142.202.240.67,142.202.240.70,103.195.103.66,84.17.53.155,185.152.67.145,79.127.159.187,35.208.49.147,180.173.74.89"
if ! nft list chain inet fw4 mangle_prerouting 2>/dev/null | grep -q "AX6_ZT_LAN_DEST_BYPASS"; then
  nft insert rule inet fw4 mangle_prerouting iifname "br-lan" meta nfproto ipv4 ip daddr { $ZT_DESTS } meta l4proto udp counter accept comment \"OpenClash AX6_ZT_LAN_DEST_BYPASS\"
fi

# AX6 ZeroTier LAN client UDP bypass: ZT uses arbitrary ephemeral source ports
# to reach changing peers/gateways (e.g. 65.20.93.61 gw-bom-01.zerotier.com).
# Classifying by port or peer IP is incomplete. Deterministic fix: bypass UDP
# from all known LAN ZT clients, except proxy-essential UDP 443/8443/853/53.
ZT_LAN_CLIENTS="192.168.5.190,192.168.5.225,192.168.5.238"
if ! nft list chain inet fw4 mangle_prerouting 2>/dev/null | grep -q "AX6_ZT_LAN_CLIENT_UDP_BYPASS"; then
  nft insert rule inet fw4 mangle_prerouting iifname "br-lan" ip saddr { $ZT_LAN_CLIENTS } ip daddr != $AX6_FAKEIP4 udp dport != { 53, 443, 853, 8443 } counter accept comment \"OpenClash AX6_ZT_LAN_CLIENT_UDP_BYPASS\"
fi

# AX6 ZeroTier IPv6 LAN client UDP bypass (same policy as IPv4 ZT clients).
ZT_LAN_CLIENTS6="fdd0:9c:3f:0:b4:d6dc:1f98:c778,fdd0:9c:3f:0:1473:5ada:6a81:9e06,fdd0:9c:3f:0:30a:5a6e:2e55:409c"
if ! nft list chain inet fw4 mangle_prerouting 2>/dev/null | grep -q "AX6_ZT_LAN_CLIENT6_UDP_BYPASS"; then
  nft insert rule inet fw4 mangle_prerouting iifname "br-lan" ip6 saddr { $ZT_LAN_CLIENTS6 } ip6 daddr != $AX6_FAKEIP6 udp dport != { 53, 443, 853, 8443 } counter accept comment \"OpenClash AX6_ZT_LAN_CLIENT6_UDP_BYPASS\"
fi

# AX6 ZeroTier LAN client IP-fragment bypass: non-initial IPv4 fragments and
# any IPv6 fragment header do not have a usable UDP dport expression; bypass
# them explicitly for ZT clients so fragments cannot fall through to TPROXY.
if ! nft list chain inet fw4 mangle_prerouting 2>/dev/null | grep -q "AX6_ZT_LAN_CLIENT_FRAG_BYPASS"; then
  nft insert rule inet fw4 mangle_prerouting iifname "br-lan" ip saddr { $ZT_LAN_CLIENTS } ip daddr != $AX6_FAKEIP4 ip frag-off \& 0x1fff != 0 counter accept comment \"OpenClash AX6_ZT_LAN_CLIENT_FRAG_BYPASS\"
fi
if ! nft list chain inet fw4 mangle_prerouting 2>/dev/null | grep -q "AX6_ZT_LAN_CLIENT6_FRAG_BYPASS"; then
  nft insert rule inet fw4 mangle_prerouting iifname "br-lan" ip6 saddr { $ZT_LAN_CLIENTS6 } ip6 daddr != $AX6_FAKEIP6 exthdr frag exists counter accept comment \"OpenClash AX6_ZT_LAN_CLIENT6_FRAG_BYPASS\"
fi
