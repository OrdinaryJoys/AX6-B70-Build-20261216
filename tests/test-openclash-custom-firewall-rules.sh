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

# --- FW-P1-1 argv-level: mock nft must receive 17 insert rules with quoted comments ---
cat > "$TMP/bin/nft" <<'EOS'
#!/bin/sh
for a in "$@"; do printf '%s\037' "$a" >> "$NFT_ARGV_LOG"; done
printf '\n' >> "$NFT_ARGV_LOG"
exit 0
EOS
chmod +x "$TMP/bin/nft"
: > "$TMP/nft-argv.log"
NFT_ARGV_LOG="$TMP/nft-argv.log" PATH="$TMP/bin:$PATH" sh "$CUSTOM" >/dev/null 2>&1 || fail "custom firewall script failed under mock nft"
python3 - "$TMP/nft-argv.log" <<'PY'
import sys
rows = [l.rstrip('\n').split('\x1f')[:-1] for l in open(sys.argv[1], encoding='utf-8', errors='replace')]
ins = [r for r in rows if r[:2] == ['insert', 'rule']]
if len(ins) != 17:
    raise SystemExit(f'expected 17 nft insert calls, got {len(ins)}')
for r in ins:
    if 'comment' not in r:
        raise SystemExit(f'insert without comment: {r}')
    i = r.index('comment')
    # The shell does word-split on the escaped-quote form; nft CLI rejoins argv
    # with spaces, so require the comment tail to rejoin into a quoted phrase.
    tail = ' '.join(r[i + 1:])
    if not (tail.startswith('"OpenClash AX6_') and tail.endswith('"')):
        raise SystemExit(f'comment does not rejoin to quoted phrase: {tail!r}')
    if len(r) - (i + 1) < 2:
        raise SystemExit(f'comment tail unexpectedly short: {r}')
print('PASS: 17 nft insert calls rejoin to comment "OpenClash AX6_..." (FW-P1-1 argv)')
PY
pass "mock-nft argv verifies 17 inserts / quoted comments (FW-P1-1 argv level)"

# --- FW-P1-2: uci-defaults migration behavior ---
mkdir -p "$TMP/rom" "$TMP/case1" "$TMP/case2" "$TMP/case3" "$TMP/case4" "$TMP/case5" "$TMP/case6" "$TMP/case7"
cp "$CUSTOM" "$TMP/rom/custom.sh"
LEGACY_B65="$ROOT/tests/fixtures/openclash_custom_firewall_rules.b65-legacy.sh"
LEGACY_H01="$ROOT/tests/fixtures/openclash_custom_firewall_rules.h01-rt06-v1.sh"
[ -f "$LEGACY_B65" ] || fail "missing B65 legacy fixture"
[ -f "$LEGACY_H01" ] || fail "missing H01 v1 fixture"

# Case 1: real B65 legacy fixture -> v2 + verified backup + idempotent second run
cp "$LEGACY_B65" "$TMP/case1/custom.sh"
AX6_CUSTOM_FW_PATH="$TMP/case1/custom.sh" AX6_ROM_CUSTOM_FW_PATH="$TMP/rom/custom.sh" sh "$MIGRATE"
grep -Fq '# AX6 RT-06 custom firewall hardening v2' "$TMP/case1/custom.sh" || fail "case1 B65 legacy not upgraded"
[ -f "$TMP/case1/custom.sh.pre-rt06-v2.bak" ] || fail "case1 backup not created"
cmp -s "$LEGACY_B65" "$TMP/case1/custom.sh.pre-rt06-v2.bak" || fail "case1 backup differs from original"
[ -x "$TMP/case1/custom.sh" ] || fail "case1 migrated script not executable"
sha_before=$( (sha256sum "$TMP/case1/custom.sh" 2>/dev/null || shasum -a 256 "$TMP/case1/custom.sh") | awk '{print $1}' )
AX6_CUSTOM_FW_PATH="$TMP/case1/custom.sh" AX6_ROM_CUSTOM_FW_PATH="$TMP/rom/custom.sh" sh "$MIGRATE"
sha_after=$( (sha256sum "$TMP/case1/custom.sh" 2>/dev/null || shasum -a 256 "$TMP/case1/custom.sh") | awk '{print $1}' )
[ "$sha_before" = "$sha_after" ] || fail "case1 second run changed v2 file"
[ "$(ls "$TMP/case1"/*.bak 2>/dev/null | wc -l | tr -d ' ')" = "1" ] || fail "case1 second run created extra backup"

# Case 2: real H01 RT-06 v1 fixture -> v2 + verified backup
cp "$LEGACY_H01" "$TMP/case2/custom.sh"
AX6_CUSTOM_FW_PATH="$TMP/case2/custom.sh" AX6_ROM_CUSTOM_FW_PATH="$TMP/rom/custom.sh" sh "$MIGRATE"
grep -Fq '# AX6 RT-06 custom firewall hardening v2' "$TMP/case2/custom.sh" || fail "case2 H01 v1 not upgraded"
cmp -s "$LEGACY_H01" "$TMP/case2/custom.sh.pre-rt06-v2.bak" || fail "case2 backup differs from original"

# Case 3: already v2+ custom script -> untouched, no backup
printf '#!/bin/sh\n# AX6 RT-06 custom firewall hardening v2\n# user custom tweak\n' > "$TMP/case3/custom.sh"
AX6_CUSTOM_FW_PATH="$TMP/case3/custom.sh" AX6_ROM_CUSTOM_FW_PATH="$TMP/rom/custom.sh" sh "$MIGRATE"
grep -Fq '# user custom tweak' "$TMP/case3/custom.sh" || fail "case3 v2+ user tweak clobbered"
[ ! -e "$TMP/case3/custom.sh.pre-rt06-v2.bak" ] || fail "case3 unexpected backup created"

# Case 4: unrelated third-party script -> untouched
printf '#!/bin/sh\n# unrelated custom rules\nexit 0\n' > "$TMP/case4/custom.sh"
AX6_CUSTOM_FW_PATH="$TMP/case4/custom.sh" AX6_ROM_CUSTOM_FW_PATH="$TMP/rom/custom.sh" sh "$MIGRATE"
grep -Fq '# unrelated custom rules' "$TMP/case4/custom.sh" || fail "case4 unrelated script clobbered"
[ ! -e "$TMP/case4/custom.sh.pre-rt06-v2.bak" ] || fail "case4 unexpected backup created"

# Case 5: unknown old-token script (not known hash/v1 marker) -> untouched, no backup
printf '#!/bin/sh\nnft insert rule inet fw4 mangle_prerouting ip saddr 192.0.2.1 counter accept comment AX6_ZT_LAN_CLIENT_UDP_BYPASS\n' > "$TMP/case5/custom.sh"
cp "$TMP/case5/custom.sh" "$TMP/case5/orig"
AX6_CUSTOM_FW_PATH="$TMP/case5/custom.sh" AX6_ROM_CUSTOM_FW_PATH="$TMP/rom/custom.sh" sh "$MIGRATE"
cmp -s "$TMP/case5/orig" "$TMP/case5/custom.sh" || fail "case5 unknown script was modified"
[ ! -e "$TMP/case5/custom.sh.pre-rt06-v2.bak" ] || fail "case5 unexpected backup created"

# Case 6: invalid/old ROM source -> no migration
printf '#!/bin/sh\n# not RT-06 v2\n' > "$TMP/rom-bad.sh"
cp "$LEGACY_B65" "$TMP/case6/custom.sh"
AX6_CUSTOM_FW_PATH="$TMP/case6/custom.sh" AX6_ROM_CUSTOM_FW_PATH="$TMP/rom-bad.sh" sh "$MIGRATE"
cmp -s "$LEGACY_B65" "$TMP/case6/custom.sh" || fail "case6 migrated from invalid ROM"
[ ! -e "$TMP/case6/custom.sh.pre-rt06-v2.bak" ] || fail "case6 unexpected backup from invalid ROM"

# Case 7: backup failure must fail closed (no overwrite)
cp "$LEGACY_B65" "$TMP/case7/custom.sh"
chmod 0555 "$TMP/case7"
set +e
AX6_CUSTOM_FW_PATH="$TMP/case7/custom.sh" AX6_ROM_CUSTOM_FW_PATH="$TMP/rom/custom.sh" sh "$MIGRATE" >/dev/null 2>&1
rc_backupfail=$?
set -e
chmod 0755 "$TMP/case7"
[ "$rc_backupfail" -ne 0 ] || fail "case7 backup failure unexpectedly succeeded"
cmp -s "$LEGACY_B65" "$TMP/case7/custom.sh" || fail "case7 script overwritten despite backup failure"
[ ! -e "$TMP/case7/custom.sh.pre-rt06-v2.bak" ] || fail "case7 backup unexpectedly exists"

pass "96-ax6-openclash-custom-fw-rt06 migration verified (B65/H01 fixtures, fail-closed backup, ROM-v2, unknown untouched, idempotent)"

echo "test-openclash-custom-firewall-rules: PASS"
