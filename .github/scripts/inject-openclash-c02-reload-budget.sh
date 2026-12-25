#!/bin/sh
# AX6 C-02: keep the fw4 include during reloads + let fw4 include wait longer
# than the 30s default via firewall4 main.uc (patched separately in build).
# This injector adds the init-side A changes: atomic include write, no rm in
# revert_firewall, rm in stop_service, and AX6_APPLY_LOCK_TRIES=45 on include.
# Idempotent; fail-hard on anchor drift; preserves executable mode.
set -eu

[ "$#" -eq 1 ] || {
	echo "usage: $0 <openclash-init-script>" >&2
	exit 64
}
target="$1"
[ -f "$target" ] || {
	echo "OpenClash init script is missing: $target" >&2
	exit 2
}

if grep -Fq '# AX6 C-02 A+C test: atomic include write' "$target"; then
	exit 0
fi

python3 - "$target" <<'PY' || exit 2
import os
import stat
import sys

p = sys.argv[1]
s = open(p).read()

old1 = '''mkdir -p /var/etc
cat > "/var/etc/openclash.include" <<-EOF
/etc/init.d/openclash reload "firewall"
EOF
'''
new1 = '''mkdir -p /var/etc
# AX6 C-02 A+C test: atomic include write, keep include for concurrent fw4
ax6_include_tmp="/var/etc/openclash.include.$$"
cat > "$ax6_include_tmp" <<-EOF
AX6_APPLY_LOCK_TRIES=45 /etc/init.d/openclash reload "firewall"
EOF
mv -f "$ax6_include_tmp" "/var/etc/openclash.include"
'''

old2 = '''revert_firewall()
{
   rm -rf /var/etc/openclash.include

   ip rule del fwmark "$PROXY_FWMARK" table "$PROXY_ROUTE_TABLE"
'''
new2 = '''revert_firewall()
{
   # AX6 C-02 A+C test: keep include during reloads; stop_service removes it
   ip rule del fwmark "$PROXY_FWMARK" table "$PROXY_ROUTE_TABLE"
'''

old3 = '''      revert_firewall

      LOG_OUT "Step 3: Close The OpenClash Services..."
'''
new3 = '''      revert_firewall
      rm -f /var/etc/openclash.include

      LOG_OUT "Step 3: Close The OpenClash Services..."
'''

for i, (o, n) in enumerate([(old1, new1), (old2, new2), (old3, new3)], 1):
    if s.count(o) != 1:
        print(f"C-02 anchor {i} count={s.count(o)} (expected 1)", file=sys.stderr)
        sys.exit(2)
    s = s.replace(o, n, 1)

mode = stat.S_IMODE(os.stat(p).st_mode)
tmp = p + '.ax6c02.$$'
open(tmp, 'w').write(s)
os.chmod(tmp, mode)
os.replace(tmp, p)
PY

sh -n "$target"
grep -Fq 'AX6_APPLY_LOCK_TRIES=45 /etc/init.d/openclash reload "firewall"' "$target"
