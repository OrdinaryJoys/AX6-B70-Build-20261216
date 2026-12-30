#!/bin/sh
# AX6 C-02: keep the fw4 include during reloads + let fw4 include wait longer
# than the 30s default via firewall4 main.uc (patched separately in build).
# This injector adds the init-side A changes: atomic include write, no rm in
# revert_firewall, rm in stop_service, with a shared monotonic lock budget.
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
new1 = '''# AX6 C-02: publish a complete include or fail before claiming success.
mkdir -p /var/etc || return 1
local ax6_include_path=/var/etc/openclash.include ax6_include_tmp
[ ! -d "$ax6_include_path" ] || return 1
ax6_include_tmp=$(mktemp /var/etc/.openclash.include.XXXXXX) || return 1
if ! cat > "$ax6_include_tmp" <<-'EOF'
IFS=' ' read -r ax6_uptime ax6_unused < /proc/uptime || exit 1
AX6_FW4_STARTED=${ax6_uptime%%.*}
AX6_APPLY_LOCK_TRIES=45
export AX6_FW4_STARTED AX6_APPLY_LOCK_TRIES
exec /etc/init.d/openclash reload "firewall"
EOF
then
   rm -f "$ax6_include_tmp"
   return 1
fi
if ! mv -f "$ax6_include_tmp" "$ax6_include_path"; then
   rm -f "$ax6_include_tmp"
   return 1
fi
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
      if rm -f /var/etc/openclash.include; then
         :
      else
         ax6_remove_rc=$?
         [ "$ax6_stop_state_rc" -ne 0 ] || ax6_stop_state_rc=$ax6_remove_rc
         LOG_WARN "AX6 stop: include removal failed; completing cleanup"
      fi

      LOG_OUT "Step 3: Close The OpenClash Services..."
'''

old4 = '''      procd_kill "openclash" "openclash"
      for i in $(seq 1 10); do
         procd_running "openclash" >/dev/null && sleep 1 || break
      done
'''
new4 = '''      procd_kill "openclash" "openclash"
      # A removed procd entry alone does not prove the core has exited.
      local ax6_poll=0
      while :; do
         if ! procd_running "openclash" >/dev/null; then
            if pidof clash >/dev/null 2>&1; then
               :
            elif [ "$?" -eq 1 ]; then
               break
            fi
         fi
         if [ "$ax6_poll" -ge 10 ]; then
            [ "$ax6_stop_state_rc" -ne 0 ] || ax6_stop_state_rc=1
            LOG_WARN "AX6 stop: cannot confirm core exit; completing cleanup"
            break
         fi
         ax6_poll=$((ax6_poll + 1))
         sleep 1
      done
'''
old5 = '''      LOG_OUT "Step 5: Delete OpenClash Residue File..."
      LOG_TIP "OpenClash Already Stop!"
'''
new5 = '''      LOG_OUT "Step 5: Delete OpenClash Residue File..."
      # Success is reported only after the final service close.
'''
old6 = '''   echo "OpenClash Already Stop!"

   # rc.common's stop() deletes the procd service right after this function and answers
'''
new6 = '''   # Report the first cleanup error even if the subsequent procd close succeeds.
   # rc.common's stop() deletes the procd service right after this function and answers
'''

edits = [(old1, new1), (old2, new2), (old3, new3), (old4, new4), (old5, new5), (old6, new6)]
if s.count("\nstop_service()\n{\n") != 1 or s.count("   ax6_stop_state_rc=$?\n") != 1:
    sys.exit("C-02: missing stop_service or state-result guard")
stop, end, _ = s.split("\nstop_service()\n{\n", 1)[1].partition("\n}")
stop += "\n"
if not end or "   ax6_stop_state_rc=$?\n" not in stop or any(o not in stop and n not in stop for o, n in edits[2:]):
    sys.exit("C-02: stop anchors outside stop_service")
# Only the threshold is consumed. After the tenth hit, drain the
# pipeline so the producers finish without SIGPIPE. Keep date and log
# ordering semantics, including late arrivals and malformed timestamps.
old7 = r"""      RELOAD_COUNT=$(grep "Reload OpenClash Firewall Rules...$" "$LOG_FILE" | awk '{print $1" "$2}' | while read t; do
         TS=$(date -d "$t" +%s 2>/dev/null)
         [ -n "$TS" ] && [ $((NOW_TS - TS)) -le 300 ] && echo 1
      done | wc -l)
      if [ "$RELOAD_COUNT" -ge "$MAX_RELOAD" ]; then
"""
new7 = r"""      RELOAD_COUNT=$(grep "Reload OpenClash Firewall Rules...$" "$LOG_FILE" | awk '{print $1" "$2}' | {
         ax6_recent=0
         while read t; do
            TS=$(date -d "$t" +%s 2>/dev/null)
            if [ -n "$TS" ] && [ $((NOW_TS - TS)) -le 300 ]; then
               ax6_recent=$((ax6_recent + 1))
               if [ "$ax6_recent" -eq "$MAX_RELOAD" ]; then
                  cat >/dev/null
                  break
               fi
            fi
         done
         printf '%s\n' "$ax6_recent"
      })
      if [ "$RELOAD_COUNT" -ge "$MAX_RELOAD" ]; then
"""
if s.count('RELOAD_COUNT') != 2 or s.count('   MAX_RELOAD=10\n') != 1:
    sys.exit("C-02: rate threshold contract drift")
edits.append((old7, new7))
if all(s.count(n) == 1 and o not in s for o, n in edits):
    sys.exit(0)
for i, (o, n) in enumerate(edits, 1):
    if s.count(o) != 1 or n in s:
        print(f"C-02 anchor {i} count={s.count(o)} (expected 1)", file=sys.stderr)
        sys.exit(2)
    s = s.replace(o, n, 1)

mode = stat.S_IMODE(os.stat(p).st_mode)
import subprocess
import tempfile
with tempfile.NamedTemporaryFile("w", dir=os.path.dirname(p) or ".", delete=False) as f:
    tmp = f.name
    try:
        f.write(s)
        f.close()
        os.chmod(tmp, mode)
        subprocess.run(["sh", "-n", tmp], check=True)
        os.replace(tmp, p)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
PY

sh -n "$target"
grep -Fq 'exec /etc/init.d/openclash reload "firewall"' "$target"
