#!/bin/sh
# B83 RT-09/RT-13: upstream OpenClash init compatibility fixes.
# Covers the IPv6 fake-ip redirect chain, @localnetwork6 utun exclusion,
# config_choose background fd closure (with a real /dev/fd inheritance check),
# drift rejection and idempotence. Optional arg: a fully composed init to check.
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
INJ="$ROOT/.github/scripts/inject-openclash-rt09-rt13-upstream-fixes.py"
TMP=$(mktemp -d "${TMPDIR:-/tmp}/openclash-rt0913.XXXXXX")
cleanup_test() {
    status=$?
    trap - EXIT HUP INT TERM
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup_test EXIT HUP INT TERM

cat > "$TMP/init" <<'FIXTURE'
#!/bin/sh
config_choose()
{
   if [ ! -f "$RAW_CONFIG_FILE" ]; then
      config_load "openclash"
      config_foreach sub_info_get "config_subscribe" "$RAW_CONFIG_FILE"
      if [ "$subscribe_enable" = "1" ]; then
         LOG_OUT "Ready To Download..."
      /usr/share/openclash/openclash.sh "$RAW_CONFIG_FILE" &
         exit 0
      fi
   fi
}
set_firewall()
{
   if [ "$router_self_proxy" = "1" ]; then
      if [ "$ipv6_mode" -eq 1 ] || [ "$ipv6_mode" -eq 3 ]; then
         nft 'add chain inet fw4 openclash_output_v6'
         nft 'flush chain inet fw4 openclash_output_v6'
         if [ "$en_mode" = "fake-ip" ]; then
               nft add rule inet fw4 openclash_output ip6 nexthdr {tcp} ip6 daddr { "$fakeip_range6" } counter redirect to "$proxy_port"
         fi
      fi
   fi
}
get_config()
{
   wan_ip4s=$(/usr/share/openclash/openclash_get_network.lua "wanip" 2>/dev/null)
   wan_ip6s=$(ifconfig | grep 'inet6 addr' | awk '{print $3}' 2>/dev/null)
}
FIXTURE

cp "$TMP/init" "$TMP/target"
chmod 755 "$TMP/target"

# The unpatched init must fail closed (red test), then apply/check must pass.
if python3 "$INJ" check "$TMP/target" >/dev/null 2>&1; then
    echo 'RT-09/13 check accepted an unpatched upstream init' >&2
    exit 1
fi
python3 "$INJ" apply "$TMP/target" >/dev/null
python3 "$INJ" check "$TMP/target" >/dev/null
[ -x "$TMP/target" ] || { echo 'RT-09/13 apply changed target mode' >&2; exit 1; }
sh -n "$TMP/target"

grep -Fq 'nft add rule inet fw4 openclash_output_v6 ip6 nexthdr {tcp} ip6 daddr { "$fakeip_range6" } counter redirect to "$proxy_port"' "$TMP/target"
if grep -Fq 'nft add rule inet fw4 openclash_output ip6 nexthdr' "$TMP/target"; then
    echo 'RT-09 IPv6 fake-ip rule still targets openclash_output' >&2
    exit 1
fi
grep -Fq 'iface !~ /^utun/' "$TMP/target"
if grep -Fq "wan_ip6s=\$(ifconfig | grep 'inet6 addr'" "$TMP/target"; then
    echo 'RT-09 old all-ifconfig wan_ip6s source survived' >&2
    exit 1
fi
grep -Fq '( ax6_close_fd_if_open 8; ax6_close_fd_if_open 9; ax6_close_fd_if_open 1000; /usr/share/openclash/openclash.sh "$RAW_CONFIG_FILE" ) &' "$TMP/target"

# Idempotent apply is byte-identical; anchors removed/changed fail check.
sha1=$(shasum -a 256 "$TMP/target" | awk '{print $1}')
python3 "$INJ" apply "$TMP/target" >/dev/null
sha2=$(shasum -a 256 "$TMP/target" | awk '{print $1}')
[ "$sha1" = "$sha2" ] || { echo 'RT-09/13 apply is not idempotent' >&2; exit 1; }

sed '/AX6 RT-13/d' "$TMP/target" > "$TMP/drift-fd"
if python3 "$INJ" check "$TMP/drift-fd" >/dev/null 2>&1; then
    echo 'RT-09/13 check accepted missing RT-13 fd close' >&2
    exit 1
fi
sed 's/openclash_output_v6 ip6 nexthdr {tcp} ip6 daddr/openclash_output ip6 nexthdr {tcp} ip6 daddr/' \
    "$TMP/target" > "$TMP/drift-v6"
if python3 "$INJ" check "$TMP/drift-v6" >/dev/null 2>&1; then
    echo 'RT-09/13 check accepted IPv6 rule on the IPv4 chain' >&2
    exit 1
fi

# RT-09: run the generated wan_ip6s assignment against a captured B65 ifconfig
# shape. utun (including the fake-ip6 /126) must be excluded; LAN/WAN stay.
cat > "$TMP/bin-ifconfig" <<'EOF'
#!/bin/sh
cat <<'IFC'
br-lan    Link encap:Ethernet  HWaddr 8C:DE:F9:AD:9D:F5
          inet6 addr: fdd0:9c:3f:0:8ede:f9ff:fead:9df5/64 Scope:Global
          inet6 addr: fe80::8ede:f9ff:fead:9df5/64 Scope:Link
lan1      Link encap:Ethernet  HWaddr 8C:DE:F9:AD:9D:F5
lo        Link encap:Local Loopback
          inet6 addr: ::1/128 Scope:Host
utun      Link encap:UNSPEC  HWaddr 00-00-00-00-00-00-00-00-00-00-00-00-00-00-00-00
          inet6 addr: fe80::9b91:9d78:484c:5805/64 Scope:Link
          inet6 addr: fdfe:dcba:9876::1/126 Scope:Global
wan       Link encap:Ethernet  HWaddr 8C:DE:F9:42:48:6E
          inet6 addr: 240e:b8f:8f79:7f00:8ede:f9ff:fe42:486e/64 Scope:Global
IFC
EOF
mkdir -p "$TMP/bin"
mv "$TMP/bin-ifconfig" "$TMP/bin/ifconfig"
chmod 755 "$TMP/bin/ifconfig"

cat > "$TMP/wan-test.sh" <<'SH'
#!/bin/sh
set -eu
PATH="$1:$PATH"
eval "$(grep '^   wan_ip6s=' "$2")"
printf '%s\n' "$wan_ip6s"
SH
PATH="$TMP/bin:$PATH" sh "$TMP/wan-test.sh" "$TMP/bin" "$TMP/target" > "$TMP/wan-out"
grep -Fqx 'fdd0:9c:3f:0:8ede:f9ff:fead:9df5/64' "$TMP/wan-out"
grep -Fqx '240e:b8f:8f79:7f00:8ede:f9ff:fe42:486e/64' "$TMP/wan-out"
grep -Fqx '::1/128' "$TMP/wan-out"
if grep -Fq 'fdfe:dcba:9876::1/126' "$TMP/wan-out"; then
    echo 'RT-09 utun fake-ip6 /126 leaked into wan_ip6s' >&2
    exit 1
fi
if grep -Fq 'fe80::9b91:9d78:484c:5805/64' "$TMP/wan-out"; then
    echo 'RT-09 utun link-local leaked into wan_ip6s' >&2
    exit 1
fi
[ "$(grep -c . "$TMP/wan-out")" -eq 4 ] || {
    echo 'RT-09 wan_ip6s kept an unexpected number of addresses' >&2
    exit 1
}

# RT-13: exercise the generated background dispatch with real open fds. The
# stub records /dev/fd visibility inside the background child.
cat > "$TMP/stub-openclash.sh" <<'EOF'
#!/bin/sh
for n in 8 9 1000; do
    if [ -e "/dev/fd/$n" ]; then
        echo "OPEN $n"
    else
        echo "CLOSED $n"
    fi
done >> "$FD_LOG"
EOF
chmod 755 "$TMP/stub-openclash.sh"

cat > "$TMP/fd-driver.sh" <<'SH'
#!/bin/sh
set -eu
line=$1
dir=$2
ax6_close_fd_if_open()
{
   local ax6_fd=$1
   case "$ax6_fd" in ''|*[!0-9]*) return 0 ;; esac
   if [ -e "/proc/self/fd/$ax6_fd" ] || [ -e "/dev/fd/$ax6_fd" ]; then
      eval "exec ${ax6_fd}>&-" 2>/dev/null || true
   fi
}
FD_LOG="$dir/fd.log"
export FD_LOG
: > "$FD_LOG"
exec 8>>"$dir/fd8" 9>>"$dir/fd9" 1000>>"$dir/fd1000"
RAW_CONFIG_FILE="$dir/raw.yaml"
export RAW_CONFIG_FILE
eval "$line"
wait
SH

fd_line=$(grep -F 'ax6_close_fd_if_open 8; ax6_close_fd_if_open 9; ax6_close_fd_if_open 1000;' "$TMP/target")
fd_line=$(printf '%s\n' "$fd_line" | sed "s|/usr/share/openclash/openclash.sh|$TMP/stub-openclash.sh|")
bash "$TMP/fd-driver.sh" "$fd_line" "$TMP"
for n in 8 9 1000; do
    grep -Fqx "CLOSED $n" "$TMP/fd.log" || {
        echo "RT-13 background child inherited fd $n" >&2
        exit 1
    }
done

# Positive control: the same probe sees inherited fds without the close.
bash "$TMP/fd-driver.sh" "( $TMP/stub-openclash.sh ) &" "$TMP"
for n in 8 9 1000; do
    grep -Fqx "OPEN $n" "$TMP/fd.log" || {
        echo "RT-13 fd probe is insensitive for fd $n" >&2
        exit 1
    }
done

if [ "$#" -ge 1 ]; then
    python3 "$INJ" check "$1" >/dev/null
    grep -Fq 'openclash_output_v6 ip6 nexthdr {tcp} ip6 daddr { "$fakeip_range6" } counter redirect to "$proxy_port"' "$1"
    grep -Fq 'iface !~ /^utun/' "$1"
    grep -Fq '( ax6_close_fd_if_open 8; ax6_close_fd_if_open 9; ax6_close_fd_if_open 1000; /usr/share/openclash/openclash.sh "$RAW_CONFIG_FILE" ) &' "$1"
fi

echo 'test-openclash-rt09-rt13-fixes: PASS'
