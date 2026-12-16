#!/bin/sh
for ip in 23.224.185.82 37.77.86.34 37.77.86.138 74.113.236.194; do
  nft list chain inet fw4 dstnat 2>/dev/null | grep -q "ip daddr $ip" || \
    nft add rule inet fw4 dstnat ip daddr $ip counter return
  nft list chain inet fw4 output 2>/dev/null | grep -q "ip daddr $ip" || \
    nft add rule inet fw4 output ip daddr $ip counter return
done

# AX6 ZeroTier LAN UDP pre-TPROXY bypass (root-cause fix for LAN ZT being
# misrouted to the US proxy and for mihomo listenLocalConn port conflicts).
# Bypass both directions of ZT ports: controller/peer random destination ports
# with sport 9993, and peer destination port 9993 from arbitrary LAN source ports.
for proto in ipv4 ipv6; do
  nft list chain inet fw4 mangle_prerouting 2>/dev/null | grep "AX6_ZT_LAN_UDP_SPORT_BYPASS" | grep -q "meta nfproto $proto" || \
    nft insert rule inet fw4 mangle_prerouting iifname "br-lan" meta nfproto "$proto" udp sport { 9993, 21803, 63414 } counter accept comment AX6_ZT_LAN_UDP_SPORT_BYPASS
  nft list chain inet fw4 mangle_prerouting 2>/dev/null | grep "AX6_ZT_LAN_UDP_DPORT_BYPASS" | grep -q "meta nfproto $proto" || \
    nft insert rule inet fw4 mangle_prerouting iifname "br-lan" meta nfproto "$proto" udp dport { 9993, 21803, 63414 } counter accept comment AX6_ZT_LAN_UDP_DPORT_BYPASS
done

# AX6 ZeroTier LAN UDP destination bypass: LAN ZT clients also use ephemeral
# source ports (e.g. 32472/40546/42937/59869) to reach ZT controller/planets
# and NAT/proxy-node endpoints at 142.202.240.66/.67/.70. Those must not be
# TPROXY'd to mihomo; router-originated Hysteria2 tunnel traffic is not br-lan
# and remains unaffected.
ZT_DESTS="142.202.240.66,142.202.240.67,142.202.240.70,103.195.103.66,84.17.53.155,185.152.67.145,79.127.159.187,35.208.49.147,180.173.74.89"
if ! nft list chain inet fw4 mangle_prerouting 2>/dev/null | grep -q "AX6_ZT_LAN_DEST_BYPASS"; then
  nft insert rule inet fw4 mangle_prerouting iifname "br-lan" meta nfproto ipv4 ip daddr { $ZT_DESTS } meta l4proto udp counter accept comment AX6_ZT_LAN_DEST_BYPASS
fi

# AX6 ZeroTier LAN client UDP bypass: ZT uses arbitrary ephemeral source ports
# to reach changing peers/gateways (e.g. 65.20.93.61 gw-bom-01.zerotier.com).
# Classifying by port or peer IP is incomplete. Deterministic fix: bypass UDP
# from all known LAN ZT clients, except proxy-essential UDP 443/8443/853/53.
ZT_LAN_CLIENTS="192.168.5.190,192.168.5.225,192.168.5.238"
if ! nft list chain inet fw4 mangle_prerouting 2>/dev/null | grep -q "AX6_ZT_LAN_CLIENT_UDP_BYPASS"; then
  nft insert rule inet fw4 mangle_prerouting iifname "br-lan" ip saddr { $ZT_LAN_CLIENTS } udp dport != { 53, 443, 853, 8443 } counter accept comment AX6_ZT_LAN_CLIENT_UDP_BYPASS
fi

# AX6 ZeroTier IPv6 LAN client UDP bypass (same policy as IPv4 ZT clients).
ZT_LAN_CLIENTS6="fdd0:9c:3f:0:b4:d6dc:1f98:c778,fdd0:9c:3f:0:1473:5ada:6a81:9e06,fdd0:9c:3f:0:30a:5a6e:2e55:409c"
if ! nft list chain inet fw4 mangle_prerouting 2>/dev/null | grep -q "AX6_ZT_LAN_CLIENT6_UDP_BYPASS"; then
  nft insert rule inet fw4 mangle_prerouting iifname "br-lan" ip6 saddr { $ZT_LAN_CLIENTS6 } udp dport != { 53, 443, 853, 8443 } counter accept comment AX6_ZT_LAN_CLIENT6_UDP_BYPASS
fi

# AX6 ZeroTier LAN client IP-fragment bypass: non-initial IPv4 fragments and
# any IPv6 fragment header do not have a usable UDP dport expression; bypass
# them explicitly for ZT clients so fragments cannot fall through to TPROXY.
if ! nft list chain inet fw4 mangle_prerouting 2>/dev/null | grep -q "AX6_ZT_LAN_CLIENT_FRAG_BYPASS"; then
  nft insert rule inet fw4 mangle_prerouting iifname "br-lan" ip saddr { $ZT_LAN_CLIENTS } ip frag-off \& 0x1fff != 0 counter accept comment AX6_ZT_LAN_CLIENT_FRAG_BYPASS
fi
if ! nft list chain inet fw4 mangle_prerouting 2>/dev/null | grep -q "AX6_ZT_LAN_CLIENT6_FRAG_BYPASS"; then
  nft insert rule inet fw4 mangle_prerouting iifname "br-lan" ip6 saddr { $ZT_LAN_CLIENTS6 } exthdr frag exists counter accept comment AX6_ZT_LAN_CLIENT6_FRAG_BYPASS
fi
