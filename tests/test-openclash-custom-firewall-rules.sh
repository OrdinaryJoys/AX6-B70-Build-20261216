#!/bin/sh
# B83-H02 regression gate for FW-P1-1 (nft multi-word comment quoting + ZT port dedup)
# and FW-P1-2 (uci-defaults RT-06 v2 migration on keep-config sysupgrade).
set -eu

# shellcheck disable=SC1007 # Keep cd output independent of CDPATH.
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CUSTOM="$ROOT/AX6-IPQ/files/etc/openclash/custom/openclash_custom_firewall_rules.sh"
MIGRATE="$ROOT/AX6-IPQ/files/etc/uci-defaults/96-ax6-openclash-custom-fw-rt06"
TMP=$(mktemp -d "${TMPDIR:-/tmp}/openclash-custom-fw-test.XXXXXX")
cleanup_test() {
    status=$?
    trap - EXIT
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup_test EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }
pass() { printf 'PASS: %s\n' "$1"; }

[ -f "$CUSTOM" ] || fail "missing $CUSTOM"
[ -f "$MIGRATE" ] || fail "missing $MIGRATE"
[ -x "$MIGRATE" ] || fail "not executable: $MIGRATE"
sh -n "$CUSTOM" || fail "sh -n failed on $CUSTOM"
sh -n "$MIGRATE" || fail "sh -n failed on $MIGRATE"
pass "syntax & executable mode OK"

# --- FW-P1-1: multi-word nft comments must be shell-escaped \"OpenClash AX6_...\" ---
grep -Fq '# AX6 RT-06 custom firewall hardening v2' "$CUSTOM" || fail "missing RT-06 v2 marker"
if grep -En 'comment "OpenClash ' "$CUSTOM" >/dev/null 2>&1; then
    fail "unescaped multi-word nft comment found in $CUSTOM (FW-P1-1)"
fi
escaped_count=$(grep -Ec 'comment \\"OpenClash AX6_[A-Z0-9_]+\\"' "$CUSTOM" || true)
[ "$escaped_count" -ge 9 ] || fail "expected >= 9 escaped OpenClash comments, got $escaped_count"
pass "all $escaped_count multi-word nft comments properly escaped (FW-P1-1)"

# --- P3: ax6_zt_ports_csv() deduplication with duplicate port 9993 ---
awk '
    /^ax6_zt_ports_csv\(\)/ { grab = 1 }
    grab { print }
    grab && /^}$/ { exit }
' "$CUSTOM" > "$TMP/zt-ports.sh"
[ -s "$TMP/zt-ports.sh" ] || fail "ax6_zt_ports_csv() not found"
cat > "$TMP/fake-bin" <<'EOF'
#!/bin/sh
# Stub zerotier-cli & jsonfilter for offline dedup check
EOF
mkdir -p "$TMP/bin"
cat > "$TMP/bin/zerotier-cli" <<'EOF'
#!/bin/sh
echo '{"config":{"settings":{"primaryPort":21803,"secondaryPort":9993,"portMappingEnabled":true,"tertiaryPort":9993}}}'
EOF
cat > "$TMP/bin/jsonfilter" <<'EOF'
#!/bin/sh
case "$*" in
    *"@.config.settings"*) cat ;;
    *"@.primaryPort"*) echo 21803 ;;
    *"@.secondaryPort"*) echo 9993 ;;
    *"@.portMappingEnabled"*) echo true ;;
    *"@.tertiaryPort"*) echo 9993 ;;
esac
EOF
chmod +x "$TMP/bin/zerotier-cli" "$TMP/bin/jsonfilter"
ports_out=$(PATH="$TMP/bin:$PATH" sh -c ". '$TMP/zt-ports.sh'; ax6_zt_ports_csv")
[ "$ports_out" = "21803, 9993" ] || fail "ax6_zt_ports_csv dedup failed: expected '21803, 9993', got '$ports_out'"
pass "ax6_zt_ports_csv deduplicates ports cleanly ('$ports_out')"

# --- FW-P1-2: uci-defaults migration behavior (4 cases) ---
mkdir -p "$TMP/rom" "$TMP/case1" "$TMP/case2" "$TMP/case3" "$TMP/case4"
cp "$CUSTOM" "$TMP/rom/custom.sh"

# Case 1: legacy B65 pre-RT-06 script -> upgraded + backup saved
printf '#!/bin/sh\nnft insert rule inet fw4 mangle_prerouting ip saddr 192.0.2.1 counter accept comment AX6_ZT_LAN_CLIENT_UDP_BYPASS\n' > "$TMP/case1/custom.sh"
AX6_CUSTOM_FW_PATH="$TMP/case1/custom.sh" AX6_ROM_CUSTOM_FW_PATH="$TMP/rom/custom.sh" sh "$MIGRATE"
grep -Fq '# AX6 RT-06 custom firewall hardening v2' "$TMP/case1/custom.sh" || fail "case1 legacy B65 not upgraded"
[ -f "$TMP/case1/custom.sh.pre-rt06-v2.bak" ] || fail "case1 backup not created"

# Case 2: broken RT-06 v1 script -> upgraded + backup saved
printf '#!/bin/sh\n# AX6 RT-06 custom firewall hardening v1\n' > "$TMP/case2/custom.sh"
AX6_CUSTOM_FW_PATH="$TMP/case2/custom.sh" AX6_ROM_CUSTOM_FW_PATH="$TMP/rom/custom.sh" sh "$MIGRATE"
grep -Fq '# AX6 RT-06 custom firewall hardening v2' "$TMP/case2/custom.sh" || fail "case2 v1 not upgraded"
[ -f "$TMP/case2/custom.sh.pre-rt06-v2.bak" ] || fail "case2 backup not created"

# Case 3: already v2+ custom script -> left untouched, no backup created
printf '#!/bin/sh\n# AX6 RT-06 custom firewall hardening v2\n# user custom tweak\n' > "$TMP/case3/custom.sh"
AX6_CUSTOM_FW_PATH="$TMP/case3/custom.sh" AX6_ROM_CUSTOM_FW_PATH="$TMP/rom/custom.sh" sh "$MIGRATE"
grep -Fq '# user custom tweak' "$TMP/case3/custom.sh" || fail "case3 v2+ user tweak clobbered"
[ ! -e "$TMP/case3/custom.sh.pre-rt06-v2.bak" ] || fail "case3 unexpected backup created"

# Case 4: unrelated third-party script -> left untouched
printf '#!/bin/sh\n# unrelated custom rules\nexit 0\n' > "$TMP/case4/custom.sh"
AX6_CUSTOM_FW_PATH="$TMP/case4/custom.sh" AX6_ROM_CUSTOM_FW_PATH="$TMP/rom/custom.sh" sh "$MIGRATE"
grep -Fq '# unrelated custom rules' "$TMP/case4/custom.sh" || fail "case4 unrelated script clobbered"
[ ! -e "$TMP/case4/custom.sh.pre-rt06-v2.bak" ] || fail "case4 unexpected backup created"
pass "96-ax6-openclash-custom-fw-rt06 migration verified across all 4 cases (FW-P1-2)"

echo "test-openclash-custom-firewall-rules: PASS"
