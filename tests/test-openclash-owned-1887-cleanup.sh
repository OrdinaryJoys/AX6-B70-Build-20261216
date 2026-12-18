#!/bin/sh
# B82 E6-02: owned-only 1887 cleanup must not delete foreign 1887 rules.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
TMP=$(mktemp -d "${TMPDIR:-/tmp}/openclash-1887-cleanup.XXXXXX")
cleanup_test() { status=$?; trap - EXIT HUP INT TERM; rm -rf "$TMP"; exit "$status"; }
trap cleanup_test EXIT HUP INT TERM
python3 - "$ROOT/.github/scripts/inject-openclash-v6-tun-reload-fix.py" "$TMP/helper.sh" <<'PY'
import importlib.util, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location('v6', sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
Path(sys.argv[2]).write_text(m.HELPER)
PY
cat > "$TMP/show.txt" <<'SHOW'
0:	from all lookup local
1887:	from all to fdfe:dcba:9876::1/64 iif lo lookup 354
1887:	from all to fdfe:dcba:9877::1/64 iif lo lookup 354
1887:	from all fwmark 0x99 to fdfe:dcba:9876::1/64 iif lo lookup 354
1887:	from all to fdfe:dcba:9876::2/64 iif lo lookup 355
1887:	from 192.0.2.1 to fdfe:dcba:9876::3/64 iif lo lookup 354
1887:	from all to fdfe:dcba:9876::4/64 oif eth0 iif lo lookup 354
1887:	from all to fdfe:dcba:9876::5/64 iif lo lookup 354 sport 12345
1887:	from all to fdfe:dcba:9876::6/64 iif lo lookup 354 dport 443
1887:	from all to fdfe:dcba:9876::7/64 iif lo lookup 354 ipproto tcp
1887:	from all to fdfe:dcba:9876::8/64 iif lo lookup 354 uidrange 0-0
1887:	from all to fdfe:dcba:9876::9/64 iif lo lookup 354 tos 16
1887:	from all to fdfe:dcba:9876::a/64 iif lo lookup 3540
SHOW
cat > "$TMP/run.sh" <<'SH'
#!/bin/sh
PROXY_ROUTE_TABLE=0x162
. "$1"
SHOW=$2
LOG=$3
ip() {
  if [ "$*" = "-6 rule show" ]; then cat "$SHOW"; else printf '%s\n' "$*" >> "$LOG"; fi
}
ax6_cleanup_owned_1887
SH
sh "$TMP/run.sh" "$TMP/helper.sh" "$TMP/show.txt" "$TMP/deleted.txt"
cat "$TMP/deleted.txt"
test "$(grep -c '^-6 rule del ' "$TMP/deleted.txt")" -eq 2
grep -Fq 'to fdfe:dcba:9876::1/64' "$TMP/deleted.txt"
grep -Fq 'to fdfe:dcba:9877::1/64' "$TMP/deleted.txt"
! grep -Fq 'fwmark' "$TMP/deleted.txt"
! grep -Fq 'lookup 355' "$TMP/deleted.txt"
! grep -Fq '192.0.2.1' "$TMP/deleted.txt"
! grep -Fq 'oif eth0' "$TMP/deleted.txt"
! grep -Fq 'sport' "$TMP/deleted.txt"
! grep -Fq 'dport' "$TMP/deleted.txt"
! grep -Fq 'ipproto' "$TMP/deleted.txt"
! grep -Fq 'uidrange' "$TMP/deleted.txt"
! grep -Fq 'tos' "$TMP/deleted.txt"
! grep -Fq 'lookup 3540' "$TMP/deleted.txt"
echo 'test-openclash-owned-1887-cleanup: PASS'
