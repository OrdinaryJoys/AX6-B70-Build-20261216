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
[ -f "$TMP/case5/custom.sh.rt06-manual-required" ] || fail "case5 legacy-token unknown script did not create manual notice"
grep -Fq 'legacy AX6 token' "$TMP/case5/custom.sh.rt06-manual-required" || fail "case5 manual notice missing reason"

# Case 6: invalid/old ROM source -> no migration
printf '#!/bin/sh\n# not RT-06 v2\n' > "$TMP/rom-bad.sh"
cp "$LEGACY_B65" "$TMP/case6/custom.sh"
AX6_CUSTOM_FW_PATH="$TMP/case6/custom.sh" AX6_ROM_CUSTOM_FW_PATH="$TMP/rom-bad.sh" sh "$MIGRATE"
cmp -s "$LEGACY_B65" "$TMP/case6/custom.sh" || fail "case6 migrated from invalid ROM"
[ ! -e "$TMP/case6/custom.sh.pre-rt06-v2.bak" ] || fail "case6 unexpected backup from invalid ROM"

# Case 7: backup failure must fail closed (no overwrite)
cp "$LEGACY_B65" "$TMP/case7/custom.sh"
# Root can write through chmod 0555. Fail the exact backup copy instead.
mkdir "$TMP/backup-bin"
cat > "$TMP/backup-bin/cp" <<'STUB'
#!/bin/sh
case "$3" in
  *.pre-rt06-v2.bak) echo hit > "$COPY_HIT"; exit 19 ;;
esac
exec /bin/cp "$@"
STUB
chmod 0755 "$TMP/backup-bin/cp"
rc_backupfail=0
COPY_HIT="$TMP/backup-hit" PATH="$TMP/backup-bin:$PATH" AX6_CUSTOM_FW_PATH="$TMP/case7/custom.sh" \
    AX6_ROM_CUSTOM_FW_PATH="$TMP/rom/custom.sh" sh "$MIGRATE" >/dev/null 2>&1 || rc_backupfail=$?
[ -s "$TMP/backup-hit" ] || fail "case7 backup copy did not run"
[ "$rc_backupfail" -ne 0 ] || fail "case7 backup failure unexpectedly succeeded"
cmp -s "$LEGACY_B65" "$TMP/case7/custom.sh" || fail "case7 script overwritten despite backup failure"
[ ! -e "$TMP/case7/custom.sh.pre-rt06-v2.bak" ] || fail "case7 backup unexpectedly exists"

# Case 8 (AR-07): checksum tool failure must fail closed and retry, not treat
# the custom script as an unknown third-party script and exit 0.
mkdir -p "$TMP/case8" "$TMP/no-hash-bin"
printf '#!/bin/sh\nexit 1\n' > "$TMP/no-hash-bin/sha256sum"
printf '#!/bin/sh\nexit 1\n' > "$TMP/no-hash-bin/shasum"
chmod 0755 "$TMP/no-hash-bin/sha256sum" "$TMP/no-hash-bin/shasum"
cp "$LEGACY_B65" "$TMP/case8/custom.sh"
rc_hashfail=0
PATH="$TMP/no-hash-bin:$PATH" AX6_CUSTOM_FW_PATH="$TMP/case8/custom.sh" \
    AX6_ROM_CUSTOM_FW_PATH="$TMP/rom/custom.sh" sh "$MIGRATE" >/dev/null 2>&1 || rc_hashfail=$?
[ "$rc_hashfail" -ne 0 ] || fail "case8 hash-tool failure unexpectedly exited 0"
cmp -s "$LEGACY_B65" "$TMP/case8/custom.sh" || fail "case8 custom script modified on hash-tool failure"
[ ! -e "$TMP/case8/custom.sh.pre-rt06-v2.bak" ] || fail "case8 unexpected backup on hash-tool failure"

# Case 9 (AR-03): partial staging copy must fail closed, clean the temp file,
# and leave CUSTOM byte-identical (never expose a truncated v2-marked file).
mkdir -p "$TMP/case9" "$TMP/partial-cp-bin"
cat > "$TMP/partial-cp-bin/cp" <<'STUB'
#!/bin/sh
last=""
for a in "$@"; do last="$a"; done
case "$last" in
    *.rt06-v2.tmp.*)
        printf '# AX6 RT-06 custom firewall hardening v2\npartial\n' > "$last"
        exit 1
        ;;
esac
exec /bin/cp "$@"
STUB
chmod 0755 "$TMP/partial-cp-bin/cp"
cp "$LEGACY_B65" "$TMP/case9/custom.sh"
rc_partial=0
PATH="$TMP/partial-cp-bin:$PATH" AX6_CUSTOM_FW_PATH="$TMP/case9/custom.sh" \
    AX6_ROM_CUSTOM_FW_PATH="$TMP/rom/custom.sh" sh "$MIGRATE" >/dev/null 2>&1 || rc_partial=$?
[ "$rc_partial" -ne 0 ] || fail "case9 partial staging copy unexpectedly exited 0"
cmp -s "$LEGACY_B65" "$TMP/case9/custom.sh" || fail "case9 CUSTOM changed after partial staging copy"
if ls "$TMP/case9"/*.rt06-v2.tmp.* >/dev/null 2>&1; then
    fail "case9 left a staging temp file behind"
fi

# Case 10 (AR-04/AR-02): backup name must avoid an existing .bak.$$.N chain even
# when the PID repeats across boots, and the file log must record the migration
# (logger can be lost before logd starts).
mkdir -p "$TMP/case10"
cat > "$TMP/case10/run.sh" <<'WRAP'
#!/bin/sh
custom="$1"
migrate="$2"
: > "$custom.pre-rt06-v2.bak"
: > "$custom.pre-rt06-v2.bak.$$.1"
: > "$custom.pre-rt06-v2.bak.$$.2"
exec sh "$migrate"
WRAP
chmod 0755 "$TMP/case10/run.sh"
cp "$LEGACY_B65" "$TMP/case10/custom.sh"
AX6_CUSTOM_FW_PATH="$TMP/case10/custom.sh" AX6_ROM_CUSTOM_FW_PATH="$TMP/rom/custom.sh" \
    AX6_RT06_LOG="$TMP/case10/rt06.log" \
    sh "$TMP/case10/run.sh" "$TMP/case10/custom.sh" "$MIGRATE"
grep -Fq '# AX6 RT-06 custom firewall hardening v2' "$TMP/case10/custom.sh" || fail "case10 migration did not complete"
case10_bak=$(ls "$TMP/case10"/custom.sh.pre-rt06-v2.bak.*.3 2>/dev/null | head -n 1)
[ -n "$case10_bak" ] || fail "case10 did not select the next free .$$.N backup name"
cmp -s "$LEGACY_B65" "$case10_bak" || fail "case10 backup content mismatch"
grep -Fq 'Migrated AX6 custom firewall rules to RT-06 v2' "$TMP/case10/rt06.log" || fail "case10 file log missing migration line"

# Case 11 (AR-06): missing ROM source -> no-op, no backup.
mkdir -p "$TMP/case11"
cp "$LEGACY_B65" "$TMP/case11/custom.sh"
AX6_CUSTOM_FW_PATH="$TMP/case11/custom.sh" AX6_ROM_CUSTOM_FW_PATH="$TMP/no-such-rom.sh" sh "$MIGRATE"
cmp -s "$LEGACY_B65" "$TMP/case11/custom.sh" || fail "case11 modified custom without ROM"
[ ! -e "$TMP/case11/custom.sh.pre-rt06-v2.bak" ] || fail "case11 unexpected backup without ROM"

# Case 12 (AR-06): missing CUSTOM -> no-op, no file created.
AX6_CUSTOM_FW_PATH="$TMP/case12-missing/custom.sh" AX6_ROM_CUSTOM_FW_PATH="$TMP/rom/custom.sh" sh "$MIGRATE"
[ ! -e "$TMP/case12-missing/custom.sh" ] || fail "case12 created a missing custom script"

# Case 13 (AR-06): empty CUSTOM -> unknown/no-op, no backup.
mkdir -p "$TMP/case13"
: > "$TMP/case13/custom.sh"
AX6_CUSTOM_FW_PATH="$TMP/case13/custom.sh" AX6_ROM_CUSTOM_FW_PATH="$TMP/rom/custom.sh" sh "$MIGRATE"
[ ! -s "$TMP/case13/custom.sh" ] || fail "case13 empty custom script was changed"
[ ! -e "$TMP/case13/custom.sh.pre-rt06-v2.bak" ] || fail "case13 unexpected backup for empty script"

# Case 14 (AR-06): small pre-RT-06 script (unknown) -> untouched, no backup.
mkdir -p "$TMP/case14"
printf '#!/bin/sh\n# small pre-RT-06 custom script\nnft insert rule inet fw4 mangle_prerouting ip saddr 192.0.2.2 counter accept comment "AX6_ZT_LAN_CLIENT_UDP_BYPASS"\n' > "$TMP/case14/custom.sh"
cp "$TMP/case14/custom.sh" "$TMP/case14/orig"
AX6_CUSTOM_FW_PATH="$TMP/case14/custom.sh" AX6_ROM_CUSTOM_FW_PATH="$TMP/rom/custom.sh" sh "$MIGRATE"
cmp -s "$TMP/case14/orig" "$TMP/case14/custom.sh" || fail "case14 old small script was modified"
[ ! -e "$TMP/case14/custom.sh.pre-rt06-v2.bak" ] || fail "case14 unexpected backup for small script"

pass "96-ax6-openclash-custom-fw-rt06 migration verified (B65/H01 fixtures, fail-closed backup, ROM-v2, unknown untouched, idempotent)"

echo "test-openclash-custom-firewall-rules: PASS"
