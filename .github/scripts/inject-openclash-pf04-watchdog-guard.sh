#!/bin/sh
# AX6 PF-04 R1: boot runs /etc/rc.d/S99openclash, but the watchdog init-wait
# guard only matched /etc/init.d/openclash. The guard therefore let the
# watchdog race the boot-time restart and rewrite the dnsmasq DNS fields.
# Match both paths and bound the wait. Idempotent; fails hard if anchors drift.
set -eu

[ "$#" -eq 1 ] || {
	echo "usage: $0 <openclash-watchdog-script>" >&2
	exit 64
}

target="$1"
[ -f "$target" ] || {
	echo "OpenClash watchdog script is missing: $target" >&2
	exit 2
}

if grep -Fq 'AX6 PF-04 R1' "$target"; then
	exit 0
fi

python3 - "$target" <<'PY' || exit 2
import os
import stat
import sys

p = sys.argv[1]
s = open(p).read()
mode = stat.S_IMODE(os.stat(p).st_mode)
old = '''#wait for core start complete
while ( [ -n "$(unify_ps_pids "/etc/init.d/openclash")" ] )
do
   sleep 1
done >/dev/null 2>&1
'''
new = '''#wait for core start complete
# AX6 PF-04 R1: boot execs /etc/rc.d/S99openclash (not /etc/init.d/openclash),
# so the old guard missed the running boot init. Match both paths, bounded.
ax6_wait_inits=0
while ( [ -n "$(unify_ps_pids "/etc/init.d/openclash")" ] || [ -n "$(unify_ps_pids "/etc/rc.d/S99openclash")" ] ) && [ "$ax6_wait_inits" -lt 180 ]
do
   sleep 1
   ax6_wait_inits=$((ax6_wait_inits + 1))
done >/dev/null 2>&1
[ "$ax6_wait_inits" -lt 180 ] || LOG_WATCHDOG "PF-04: OpenClash init wait exceeded 180s; continuing watchdog"
'''
if s.count(old) != 1:
    sys.exit(2)
tmp = p + '.ax6pf04.$$'
open(tmp, 'w').write(s.replace(old, new, 1))
os.chmod(tmp, mode)
os.replace(tmp, p)
PY

sh -n "$target"
grep -Fq 'unify_ps_pids "/etc/rc.d/S99openclash"' "$target"
