#!/bin/sh
# Static contract tests for the B70 runtime fixes:
#   - LAN ZeroTier UDP pre-TPROXY bypass (incl. IPv4/IPv6 fragments)
#   - OpenClash DNS warning source replacement (doh.pub -> AliDNS)
#   - cronloglevel=9 default (suppresses normal cron.err scheduling noise)
set -eu

ROOT="$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)"
FW="$ROOT/AX6-IPQ/files/etc/openclash/custom/openclash_custom_firewall_rules.sh"
OW="$ROOT/AX6-IPQ/files/etc/openclash/custom/openclash_custom_overwrite.rb"
UC="$ROOT/AX6-IPQ/files/etc/uci-defaults/98-ax6-cronlog-defaults"
SH="$ROOT/AX6-IPQ/files/etc/openclash/custom/openclash_custom_overwrite.sh"

sh -n "$FW"
grep -Fq 'AX6_ZT_LAN_CLIENT_UDP_BYPASS' "$FW"
grep -Fq 'AX6_ZT_LAN_CLIENT6_UDP_BYPASS' "$FW"
grep -Fq 'AX6_ZT_LAN_DEST_BYPASS' "$FW"
grep -Fq 'AX6_ZT_LAN_UDP_DPORT_BYPASS' "$FW"
grep -Fq 'AX6_ZT_LAN_UDP_SPORT_BYPASS' "$FW"
grep -Fq 'AX6_ZT_LAN_CLIENT_FRAG_BYPASS' "$FW"
grep -Fq 'AX6_ZT_LAN_CLIENT6_FRAG_BYPASS' "$FW"
grep -Fq 'udp dport != { 53, 443, 853, 8443 }' "$FW"
grep -Fq '192.168.5.190,192.168.5.225,192.168.5.238' "$FW"
grep -Fq 'exthdr frag exists' "$FW"
# The shell must pass a literal & to nft, and must not background the command.
grep -Fq 'ip frag-off \& 0x1fff != 0' "$FW"
! grep -Eq '^[^#]*ip frag-off &( |$)' "$FW"

grep -Fq 'https://dns.alidns.com/dns-query' "$OW"
grep -Fq 'v["ntp"]["enable"] = false' "$OW"
grep -Fq 'V31' "$OW"
! grep -Fq 'https://doh.pub/dns-query' "$OW"

grep -Fq "openclash_custom_overwrite.rb" "$SH"
grep -Fq "cronloglevel='9'" "$UC"
grep -Fq 'uci commit system' "$UC"

echo 'PASS: AX6 LAN ZT bypass + cron/DNS runtime fix contract'
