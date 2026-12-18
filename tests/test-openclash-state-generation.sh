#!/bin/sh
# B82 effective-state generation/applied publisher tests.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
INJ="$ROOT/.github/scripts/inject-openclash-state-generation.py"
TMP=$(mktemp -d "${TMPDIR:-/tmp}/openclash-state-gen.XXXXXX")
cleanup_test() { status=$?; trap - EXIT HUP INT TERM; rm -rf "$TMP"; exit "$status"; }
trap cleanup_test EXIT HUP INT TERM

python3 - "$INJ" "$TMP/init" <<'PY'
import importlib.util, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location('sg', sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
Path(sys.argv[2]).write_text('#!/bin/sh\n' + m.OLD_PUBLISH + m.OLD_APPLY)
PY
chmod 755 "$TMP/init"
python3 "$INJ" apply "$TMP/init" >/dev/null
python3 "$INJ" check "$TMP/init" >/dev/null
[ -x "$TMP/init" ] || { echo "state-generation apply lost target mode" >&2; exit 1; }
sh -n "$TMP/init"

# Source the injected functions; driver calls the publisher/wrapper directly.
cat > "$TMP/driver.sh" <<'SH'
#!/bin/sh
. "$1"
uci_get_config() { printf '%s\n' "${TEST_EN_MODE:-fake-ip}"; }
LOG_WARN() { :; }
LOG_ERROR() { :; }
set_firewall() { return "${TEST_SET_RC:-0}"; }
AX6_FW_EFFECTIVE_STATE=$2
en_mode=fake-ip; ipv6_enable=1; ipv6_mode=3; enable_udp_proxy=1; enable_v6_udp_proxy=0
fakeip_range=198.18.0.1/16; fakeip_range6=fdfe:dcba:9876::1/64; fake_ip_range6_enable=1
router_self_proxy=1; enable_redirect_dns=1
ax6_publish_effective_state || exit 10
g1=$(sed -n 's/^generation=//p' "$AX6_FW_EFFECTIVE_STATE")
[ -n "$g1" ] || exit 11
[ "$(sed -n 's/^applied=//p' "$AX6_FW_EFFECTIVE_STATE")" = "" ] || exit 12
grep -q '^published_at=' "$AX6_FW_EFFECTIVE_STATE" || exit 13
ax6_publish_effective_state || exit 14
[ "$(sed -n 's/^generation=//p' "$AX6_FW_EFFECTIVE_STATE")" = "$g1" ] || exit 15
ax6_proxy_apply_firewall || exit 16
[ "$(sed -n 's/^applied=//p' "$AX6_FW_EFFECTIVE_STATE")" = "$g1" ] || exit 17
fakeip_range=10.0.0.1/16
ax6_publish_effective_state || exit 18
g2=$(sed -n 's/^generation=//p' "$AX6_FW_EFFECTIVE_STATE")
[ -n "$g2" ] && [ "$g2" != "$g1" ] || exit 19
[ "$(sed -n 's/^applied=//p' "$AX6_FW_EFFECTIVE_STATE")" = "" ] || exit 20
echo "generation=$g1 new=$g2 applied-cleared"
SH
chmod +x "$TMP/driver.sh"
out=$(AX6_FW_EFFECTIVE_STATE="$TMP/state1" sh "$TMP/driver.sh" "$TMP/init" "$TMP/state1")
echo "$out" | grep -q 'applied-cleared'
grep -q '^generation=' "$TMP/state1"
grep -q '^applied=' "$TMP/state1"

# Failure to compute generation must remove stale state and return nonzero.
mkdir -p "$TMP/badbin"
printf '#!/bin/sh\nexit 1\n' > "$TMP/badbin/sha256sum"
chmod +x "$TMP/badbin/sha256sum"
printf 'generation=stale\napplied=stale\n' > "$TMP/state-stale"
cat > "$TMP/fail.sh" <<'SH'
#!/bin/sh
. "$1"
uci_get_config() { printf 'fake-ip\n'; }
LOG_WARN() { :; }
LOG_ERROR() { :; }
AX6_FW_EFFECTIVE_STATE=$2
en_mode=fake-ip; ipv6_enable=0; ipv6_mode=0; enable_udp_proxy=1; enable_v6_udp_proxy=0
fakeip_range=198.18.0.1/16; fakeip_range6=0; fake_ip_range6_enable=0
router_self_proxy=1; enable_redirect_dns=1
ax6_publish_effective_state
rc=$?
[ "$rc" -ne 0 ] || exit 30
[ ! -e "$2" ] || exit 31
exit 0
SH
PATH="$TMP/badbin:$PATH" sh "$TMP/fail.sh" "$TMP/init" "$TMP/state-stale" 2>/dev/null

echo 'test-openclash-state-generation: PASS'
