#!/bin/sh
set -eu

[ "$#" -eq 1 ] || {
	echo "usage: $0 <openclash-init-script>" >&2
	exit 64
}

target="$1"
helper=/usr/bin/ax6-openclash-zerotier-bypass
# RT-08: tell the bypass that the OpenClash init already holds the shared
# net-apply flock (fd 8). Without this it would wait against its own lock.
marker='AX6_NET_APPLY_LOCK_HELD="${ax6_apply_lock_held:-0}"'
[ -f "$target" ] || {
	echo "OpenClash init script is missing: $target" >&2
	exit 2
}

grep -Fq "$marker $helper" "$target" && exit 0

tmp="${target}.ax6.$$"
trap 'rm -f "$tmp"' EXIT HUP INT TERM
cp -p "$target" "$tmp"

if ! python3 - "$tmp" "$helper" "$marker" <<'PY'
import sys
from pathlib import Path

path = Path(sys.argv[1])
helper = sys.argv[2]
marker = sys.argv[3]
text = path.read_text()

new_block = (
    'if [ -x %s ]; then\n'
    '   %s %s || LOG_ERROR "Set ZeroTier self-proxy bypass failed"\n'
    'fi\n'
) % (helper, marker, helper)
old_call = '   %s || LOG_ERROR "Set ZeroTier self-proxy bypass failed"\n' % helper
new_call = '   %s %s || LOG_ERROR "Set ZeroTier self-proxy bypass failed"\n' % (marker, helper)

if marker in text:
    raise SystemExit(0)
if old_call in text:
    # RT-08 upgrade for a pre-B83 hook: pass the current apply-lock ownership.
    if text.count(old_call) != 1:
        raise SystemExit(42)
    path.write_text(text.replace(old_call, new_call, 1))
    raise SystemExit(0)

anchor = "   /etc/openclash/custom/openclash_custom_firewall_rules.sh\n"
if text.count(anchor) != 1:
    raise SystemExit(42)
lines = text.splitlines(keepends=True)
try:
    idx = lines.index(anchor)
except ValueError:
    raise SystemExit(42)
j = idx + 1
while j < len(lines) and lines[j] != "fi\n":
    j += 1
if j >= len(lines):
    raise SystemExit(42)
out = ''.join(lines[: j + 1]) + '\n' + new_block + ''.join(lines[j + 1:])
path.write_text(out)
PY
then
	echo "OpenClash custom-firewall hook point changed upstream" >&2
	exit 2
fi

grep -Fq "$marker $helper" "$tmp" || {
	echo "OpenClash ZeroTier hook injection failed" >&2
	exit 2
}
mv "$tmp" "$target"
trap - EXIT HUP INT TERM
