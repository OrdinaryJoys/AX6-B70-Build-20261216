#!/usr/bin/env python3
"""AX6 B82 effective-state generation/applied publisher.

- ax6_publish_effective_state writes 10 fields plus generation, applied,
  published_at, request_id and owner. A same-input reload cannot displace
  pending startup or restore during the watchdog's 120-second grace period.
  generation = sha256 of the 10-field payload. If the payload changed, applied is
  cleared. A start/stop also invalidates an old stamp for identical input.
  Reload preserves a matching stamp for its rate-limit probe, then explicitly
  invalidates it under the apply lock before changing the firewall.
- ax6_mark_effective_state_applied (called by ax6_proxy_apply_firewall on success)
  records applied=generation atomically only for the exact published request.
  Both writers take a short nonblocking state-file lock, never the apply or
  reload lock while holding this lock.
- Publication failure aborts start/reload. Stop still completes cleanup and
  passes the first failure through the rc.common service_stopped hook.
- On any write/chmod/mv failure the stale state is removed so fw-health falls
  back to UCI/YAML instead of trusting an old snapshot (A-07).
- fw-health can defer repair while generation != applied and published_at is
  newer than 120s (A-02); old state files without generation remain valid.
"""
import os
import re
import sys
import tempfile

BEGIN = "# AX6 state generation v1 begin"
END = "# AX6 state generation v1 end"

OLD_PUBLISH = '''ax6_publish_effective_state()
{
   local ax6_effective_state=${AX6_FW_EFFECTIVE_STATE:-/tmp/ax6-openclash-effective.state}
   local ax6_effective_tmp="${ax6_effective_state}.tmp.$$"
   local ax6_raw_en_mode
   ax6_raw_en_mode=$(uci_get_config "en_mode")
   {
      printf 'en_mode=%s\\n' "${ax6_raw_en_mode:-}"
      printf 'ipv6_enable=%s\\n' "${ipv6_enable:-0}"
      printf 'ipv6_mode=%s\\n' "${ipv6_mode:-0}"
      printf 'enable_udp_proxy=%s\\n' "${enable_udp_proxy:-1}"
      printf 'enable_v6_udp_proxy=%s\\n' "${enable_v6_udp_proxy:-0}"
      printf 'fakeip_range=%s\\n' "${fakeip_range:-0}"
      printf 'fakeip_range6=%s\\n' "${fakeip_range6:-0}"
      printf 'fake_ip_range6_enable=%s\\n' "${fake_ip_range6_enable:-0}"
      printf 'router_self_proxy=%s\\n' "${router_self_proxy:-1}"
      printf 'enable_redirect_dns=%s\\n' "${enable_redirect_dns:-1}"
   } > "$ax6_effective_tmp" 2>/dev/null && chmod 644 "$ax6_effective_tmp" 2>/dev/null && mv -f "$ax6_effective_tmp" "$ax6_effective_state" 2>/dev/null
   rm -f "$ax6_effective_tmp" 2>/dev/null
}
'''

NEW_PUBLISH = BEGIN + r'''
ax6_publish_effective_state()
{
   local ax6_effective_state="${AX6_FW_EFFECTIVE_STATE:-/tmp/ax6-openclash-effective.state}"
   AX6_EFFECTIVE_GEN='' AX6_EFFECTIVE_REQUEST='' AX6_EFFECTIVE_OWNER=''
   AX6_EFFECTIVE_PAYLOAD='' AX6_EFFECTIVE_TIME='' AX6_EFFECTIVE_HINT=''
   ax6_state_publish_locked 7>>"${ax6_effective_state}.lock"
}
ax6_state_new_request()
{
   # Independent of the payload, PID, boot time and clock resolution.
   if [ -r /proc/sys/kernel/random/uuid ]; then
      # Read the sysctl in one buffer, not one byte per shell read.
      ax6_request=$(cat /proc/sys/kernel/random/uuid)
   else
      ax6_request=$(uuidgen)
   fi
}
ax6_state_valid_request()
{
   case "$1" in *[!0-9a-fA-F-]*|*-*-*-*-*-*) return 1 ;; esac
   case "$1" in ????????-????-4???-[89aAbB]???-????????????) return 0 ;; *) return 1 ;; esac
}
ax6_state_uptime()
{
   [ -r /proc/uptime ] || return 1
   IFS=. read -r ax6_published_at _ax6_fraction < /proc/uptime || return 1
   case "$ax6_published_at" in ''|*[!0-9]*|0?*|??????????*) return 1 ;; esac
   return 0
}
ax6_state_matches()
{
   # Compare all bytes, including field order, final newline and request ID.
   cmp -s "$1" - <<AX6_STATE
$ax6_payload
generation=$ax6_gen
applied=$2
published_at=$3
request_id=$4
owner=$5
AX6_STATE
}
ax6_state_read_matching()
{
   local ax6_i=0 ax6_line
   [ -f "$ax6_effective_state" ] && [ -r "$ax6_effective_state" ] || return 1
   while IFS= read -r ax6_line; do
      ax6_i=$((ax6_i + 1))
      case "$ax6_i" in
         11) [ "$ax6_line" = "generation=$ax6_gen" ] || return 1 ;;
         12) ax6_prior_applied=${ax6_line#applied=} ;;
         13) ax6_prior_time=${ax6_line#published_at=} ;;
         14) ax6_prior_request=${ax6_line#request_id=} ;;
         15) ax6_prior_owner=${ax6_line#owner=}; break ;;
      esac
   done < "$ax6_effective_state"
   [ "$ax6_i" -eq 15 ] || return 1
   case "$ax6_prior_applied" in ''|"$ax6_gen") ;; *) return 1 ;; esac
   case "$ax6_prior_time" in ''|*[!0-9]*|0?*|??????????*) return 1 ;; esac
   case "$ax6_prior_owner" in start|restore|reload|stop) ;; *) return 1 ;; esac
   [ "$ax6_prior_owner" != stop ] || [ -z "$ax6_prior_applied" ] || return 1
   ax6_state_valid_request "$ax6_prior_request" &&
      ax6_state_matches "$ax6_effective_state" "$ax6_prior_applied" "$ax6_prior_time" "$ax6_prior_request" "$ax6_prior_owner"
}
ax6_state_commit()
{
   local ax6_effective_tmp="${ax6_effective_state}.tmp.$$"
   if [ ! -d "$ax6_effective_state" ] &&
      printf '%s\n' "$ax6_payload" "generation=$ax6_gen" "applied=$1" \
         "published_at=$ax6_published_at" "request_id=$ax6_request" "owner=$ax6_owner" > "$ax6_effective_tmp" &&
      ax6_state_matches "$ax6_effective_tmp" "$1" "$ax6_published_at" "$ax6_request" "$ax6_owner" &&
      chmod 644 "$ax6_effective_tmp" &&
      mv -f "$ax6_effective_tmp" "$ax6_effective_state" &&
      [ ! -e "$ax6_effective_tmp" ]; then
      ax6_state_matches "$ax6_effective_state" "$1" "$ax6_published_at" "$ax6_request" "$ax6_owner" && return 0
      rm -f "$ax6_effective_state" 2>/dev/null
   fi
   rm -f "$ax6_effective_tmp" 2>/dev/null
   return 1
}
ax6_state_prepare()
{
   local ax6_raw_en_mode ax6_value
   ax6_raw_en_mode=$(uci_get_config "en_mode") || return 1
   for ax6_value in "$ax6_raw_en_mode" "${ipv6_enable:-0}" "${ipv6_mode:-0}" \
      "${enable_udp_proxy:-1}" "${enable_v6_udp_proxy:-0}" "${fakeip_range:-0}" \
      "${fakeip_range6:-0}" "${fake_ip_range6_enable:-0}" "${router_self_proxy:-1}" \
      "${enable_redirect_dns:-1}"; do
      case "$ax6_value" in ''|*'
'*) return 1 ;; esac
   done
   ax6_payload="en_mode=$ax6_raw_en_mode
ipv6_enable=${ipv6_enable:-0}
ipv6_mode=${ipv6_mode:-0}
enable_udp_proxy=${enable_udp_proxy:-1}
enable_v6_udp_proxy=${enable_v6_udp_proxy:-0}
fakeip_range=${fakeip_range:-0}
fakeip_range6=${fakeip_range6:-0}
fake_ip_range6_enable=${fake_ip_range6_enable:-0}
router_self_proxy=${router_self_proxy:-1}
enable_redirect_dns=${enable_redirect_dns:-1}"
   ax6_gen=$(sha256sum <<AX6_PAYLOAD
$ax6_payload
AX6_PAYLOAD
   ) || return 1
   ax6_gen=${ax6_gen%% *}
   case "$ax6_gen" in *[!0-9a-f]*) return 1 ;; esac
   [ "${#ax6_gen}" -eq 64 ] && ax6_state_new_request && ax6_state_valid_request "$ax6_request" && ax6_state_uptime
}
ax6_state_publish_locked()
{
   # fd 7 is scoped to this call. Never wait while holding procd/apply locks.
   flock -n 7 || { LOG_WARN "AX6 effective state publication lock unavailable"; return 1; }
   local ax6_gen ax6_payload ax6_request ax6_published_at _ax6_fraction ax6_applied=
   local ax6_prior_applied ax6_prior_time ax6_prior_request ax6_prior_owner ax6_owner
   case "${ax6_fresh_state:-0}" in
      start|restore) ax6_owner=$ax6_fresh_state ;;
      1) ax6_owner=stop ;;
      *) ax6_owner=reload ;;
   esac
   if ! ax6_state_prepare; then
      rm -f "$ax6_effective_state" 2>/dev/null
      LOG_WARN "AX6 effective state generation failed; removed stale state"
      return 1
   fi
   if { [ "$ax6_owner" = reload ] || [ "$ax6_owner" = restore ]; } && ax6_state_read_matching &&
      [ "$ax6_prior_time" -le "$ax6_published_at" ]; then
      ax6_applied=$ax6_prior_applied
      # Re-reading pending input must not renew the watchdog grace period.
      if [ -z "$ax6_applied" ]; then
         # A no-op or rate-limited reload can otherwise orphan the only
         # worker responsible for installing the initial firewall.
         if { [ "$ax6_prior_owner" = start ] || [ "$ax6_prior_owner" = restore ]; } &&
            [ $((ax6_published_at - ax6_prior_time)) -lt 120 ]; then
            LOG_WARN "AX6 same configuration still starting; reload deferred"
            return 1
         fi
         # Restore starts a new worker after subscription download. Its
         # grace period starts now, even if revert ran minutes earlier.
         if [ "$ax6_owner" = reload ]; then ax6_published_at=$ax6_prior_time; fi
      fi
   fi
   # fw4 already replaced its main table. Even identical input must be
   # reconfirmed. Leave pending if fd8 admission or the probe fails.
   if [ -n "${ax6_fw4_start:-}" ] || [ "$ax6_owner" = restore ]; then ax6_applied=; fi
   if ! ax6_state_commit "$ax6_applied"; then
      rm -f "$ax6_effective_state" 2>/dev/null
      LOG_WARN "AX6 effective state publish failed; removed stale state"
      return 1
   fi
   AX6_EFFECTIVE_GEN=$ax6_gen
   AX6_EFFECTIVE_REQUEST=$ax6_request
   AX6_EFFECTIVE_OWNER=$ax6_owner
   AX6_EFFECTIVE_PAYLOAD=$ax6_payload
   AX6_EFFECTIVE_TIME=$ax6_published_at
   AX6_EFFECTIVE_HINT=$ax6_applied
   return 0
}
ax6_mark_effective_state_applied()
{
   local ax6_expected_gen="${1:-${AX6_EFFECTIVE_GEN:-}}"
   if ! ax6_update_state_stamp "$ax6_expected_gen" "$ax6_expected_gen"; then
      LOG_ERROR "AX6 firewall installed but effective state confirmation failed"
      return 1
   fi
   return 0
}
ax6_clear_effective_state_applied()
{
   if ! ax6_update_state_stamp "${AX6_EFFECTIVE_GEN:-}" ""; then
      LOG_ERROR "AX6 cannot invalidate effective state before firewall update"
      return 1
   fi
   return 0
}
ax6_update_state_stamp()
{
   local ax6_effective_state="${AX6_FW_EFFECTIVE_STATE:-/tmp/ax6-openclash-effective.state}"
   ax6_state_stamp_locked "$1" "$2" 7>>"${ax6_effective_state}.lock"
}
ax6_state_stamp_locked()
{
   local ax6_gen="${AX6_EFFECTIVE_GEN:-}" ax6_payload="${AX6_EFFECTIVE_PAYLOAD:-}"
   local ax6_request="${AX6_EFFECTIVE_REQUEST:-}" ax6_published_at="${AX6_EFFECTIVE_TIME:-}"
   local ax6_prior_applied ax6_owner="${AX6_EFFECTIVE_OWNER:-}"
   flock -n 7 || return 1
   [ "${#ax6_gen}" -eq 64 ] && [ "$1" = "$ax6_gen" ] && [ -n "$ax6_payload" ] || return 1
   # A stop invalidates ownership. It never installs a ruleset to confirm.
   [ "$ax6_owner" != stop ] || return 1
   case "$2" in ''|"$ax6_gen") ;; *) return 1 ;; esac
   # The local hint selects a comparison, never authorizes a write.
   # Compare every byte under fd7, including the final newline. A sibling
   # may have updated applied for this same request. Only that bit may vary.
   [ -f "$ax6_effective_state" ] && [ ! -L "$ax6_effective_state" ] || return 1
   case "$ax6_owner" in start|restore|reload) ;; *) return 1 ;; esac
   case "$ax6_published_at" in ''|*[!0-9]*|0?*|??????????*) return 1 ;; esac
   ax6_state_valid_request "$ax6_request" || return 1
   ax6_prior_applied=${AX6_EFFECTIVE_HINT:-}
   case "$ax6_prior_applied" in ''|"$ax6_gen") ;; *) return 1 ;; esac
   if ax6_state_matches "$ax6_effective_state" "$ax6_prior_applied" "$ax6_published_at" "$ax6_request" "$ax6_owner"; then
      :
   else
      [ "$?" = 1 ] || return 1
      if [ -z "$ax6_prior_applied" ]; then ax6_prior_applied=$ax6_gen; else ax6_prior_applied=; fi
      ax6_state_matches "$ax6_effective_state" "$ax6_prior_applied" "$ax6_published_at" "$ax6_request" "$ax6_owner" || return 1
   fi
   if [ "$ax6_prior_applied" != "$2" ]; then ax6_state_commit "$2" || return 1; fi
   AX6_EFFECTIVE_HINT=$2
   return 0
}
''' + END + '\n'

OLD_APPLY = '''ax6_proxy_apply_firewall()
{
   local status=0
   set_firewall || status=$?
   if [ "$status" -ne 0 ]; then
      LOG_ERROR "AX6 firewall installation failed ($status); no success recorded"
   fi
   return "$status"
}
'''

NEW_APPLY = '''ax6_proxy_apply_firewall()
{
   local status=0
   set_firewall || status=$?
   if [ "$status" -ne 0 ]; then
      LOG_ERROR "AX6 firewall installation failed ($status); no success recorded"
   elif [ "${ax6_defer_stamp:-0}" != 1 ]; then
      ax6_mark_effective_state_applied || status=$?
   fi
   return "$status"
}
'''

# Preserve the literal get_config call in each upstream header. Existing
# startup/serialization checks require it to follow the respective locks.
START_GUARD = '''      local ax6_fresh_state=start
      get_config
      ax6_start_state_rc=$?
      if [ "$ax6_start_state_rc" -ne 0 ]; then
         LOG_ERROR "AX6 start aborted: effective state unavailable"
         # Returning here would let rc.common close an empty service and
         # launch the watchdog via service_started.
         exit "$ax6_start_state_rc"
      fi
'''
RELOAD_GUARD = '''   get_config
   ax6_reload_state_rc=$?
   if [ "$ax6_reload_state_rc" -ne 0 ]; then
      LOG_ERROR "AX6 reload aborted: effective state unavailable"
      return "$ax6_reload_state_rc"
   fi
'''
STOP_GUARD = '''   get_config
   ax6_stop_state_rc=$?
   if [ "$ax6_stop_state_rc" -ne 0 ]; then
      LOG_WARN "AX6 stop: effective state unavailable; completing cleanup"
   fi
'''
STOP_END = '''   procd_close_service "set"
}
'''
STOP_RESULT = '''   (
      # procd.sh restores the JSON namespace after ubus. Propagate the
      # transport failure even when json_cleanup itself succeeds.
      ubus() { command ubus -t 2 "$@" || exit 1; }
      procd_close_service "set"
   )
   ax6_close_rc=$?
   [ "$ax6_stop_state_rc" -ne 0 ] || ax6_stop_state_rc=$ax6_close_rc
   if [ "$ax6_stop_state_rc" -eq 0 ]; then
      command -v LOG_TIP >/dev/null 2>&1 && LOG_TIP "OpenClash Already Stop!"
      echo "OpenClash Already Stop!"
   fi
   return "$ax6_stop_state_rc"
}

# rc.common calls this after deleting the service and ignores stop_service's
# return value. Keep the first failure visible without skipping that deletion.
service_stopped()
{
   return "${ax6_stop_state_rc:-0}"
}
'''
SITES = (
    ('start_service', '      get_config\n', START_GUARD),
    ('reload_service', '   get_config\n', RELOAD_GUARD),
    ('stop_service', '   get_config\n', STOP_GUARD),
    ('stop_service', STOP_END, STOP_RESULT),
    ('restart', '   stop_service\n   start\n', '''   stop_service || return $?
   start || return $?
   [ "${AX6_JOB_STOP_EXPECTED+x}" != x ] || ax6_job_confirm
'''),
)


def die(msg):
    sys.stderr.write(msg + "\n")
    raise SystemExit(2)


def edit_callers(text, verify=False):
    if len(re.findall(r'^[ \t]*get_config(?:[ \t]|$)', text, re.M)) != 3:
        die("inject-state-generation: get_config caller count drifted")
    if text.count('service_stopped()') != int(verify):
        die("inject-state-generation: service_stopped hook missing or already owned")
    for name, old, new in SITES:
        header = f'\n{name}()\n{{\n'
        if text.count(header) != 1:
            die(f"inject-state-generation: {name} definition absent or duplicated")
        start = text.index(header) + len(header)
        # Match the full body, including the unindented closing brace.
        end = text.find('\n}', start)
        if end < 0:
            die(f"inject-state-generation: {name} closing brace absent")
        anchor = new if verify else old
        pos = text.find(anchor, start)
        if pos == -1 or pos >= end or text.find(anchor, pos + 1, end + 3) != -1:
            die(f"inject-state-generation: {name} caller anchor missing or drifted")
        if not verify:
            text = text[:pos] + new + text[pos + len(old):]
    return text


def check(text):
    if text.count(BEGIN) != 1 or text.count(END) != 1:
        die("inject-state-generation: markers missing/duplicated")
    if text.count(NEW_PUBLISH) != 1 or text.count(NEW_APPLY) != 1:
        die("inject-state-generation: new publisher/wrapper missing or drifted")
    if text.count(OLD_PUBLISH) or text.count(OLD_APPLY):
        die("inject-state-generation: old publisher/wrapper still present")
    if text.count("ax6_mark_effective_state_applied()") != 1:
        die("inject-state-generation: mark-applied helper missing")
    edit_callers(text, verify=True)
    return 0


def apply(text):
    if BEGIN in text:
        check(text)
        return text
    if text.count(OLD_PUBLISH) != 1 or text.count(OLD_APPLY) != 1:
        die("inject-state-generation: old anchors missing/ambiguous")
    out = edit_callers(text.replace(OLD_PUBLISH, NEW_PUBLISH, 1).replace(OLD_APPLY, NEW_APPLY, 1))
    check(out)
    return out


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("apply", "check"):
        sys.stderr.write("usage: %s <apply|check> <openclash-init>\n" % sys.argv[0])
        return 64
    mode, target = sys.argv[1], sys.argv[2]
    try:
        with open(target, "r", encoding="utf-8") as f:
            text = f.read()
    except OSError as exc:
        sys.stderr.write("cannot read %s: %s\n" % (target, exc))
        return 2
    try:
        if mode == "check":
            check(text); print("inject-state-generation: check PASS"); return 0
        _mode = os.stat(target).st_mode & 0o7777
        out = apply(text)
    except SystemExit:
        return 2
    directory = os.path.dirname(os.path.abspath(target))
    fd, tmp = tempfile.mkstemp(prefix=".openclash-stategen.", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(out)
        os.chmod(tmp, _mode)
        os.replace(tmp, target)
        tmp = None
    except OSError as exc:
        sys.stderr.write("cannot write %s: %s\n" % (target, exc))
        return 2
    finally:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    print("inject-state-generation: applied")
    return 0


if __name__ == "__main__":
    sys.exit(main())
