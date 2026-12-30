#!/usr/bin/env python3
"""AX6 B76 startup/reload hardening for OpenClash init.

1) check_core_status: create IPv6 TUN policy only when ipv6_enable=1, matching
   the helper/fw-check semantics (upstream only looked at ipv6_mode 2|3).
2) reload_service: serialize all reload paths through a process-held flock so
   watchdog / fw4 include / fw-health manual reloads cannot interleave.

Usage:
  inject-openclash-startup-reload-guards.py apply <openclash-init>
  inject-openclash-startup-reload-guards.py check <openclash-init>
"""
import os
import sys
import tempfile

GUARD_MARKER = "# AX6 IPv6 TUN startup guard v1"
LOCK_MARKER = "# AX6 reload serialization v1"
STATE_MARKER = "# AX6 effective state v1"
GET_CONFIG_HEAD = """get_config()
{
   RAW_CONFIG_FILE="""
GET_CONFIG_END = """   [ -z "$dns_port" ] && dns_port=7874 && uci -q set openclash.config.dns_port=7874
   uci -q commit openclash
}
"""
NEW_GET_CONFIG_END = """   [ -z "$dns_port" ] && dns_port=7874 && uci -q set openclash.config.dns_port=7874
   uci -q commit openclash
   ax6_publish_effective_state
}
"""
STATE_FN = """# AX6 effective state v1
# Publish the resolved get_config values for the read-only fw-health probe.
# This is the same source of truth used to build TUN policy (incl. raw en_mode,
# YAML fake-ip ranges and the derived fake_ip_range6_enable); no credentials.
ax6_publish_effective_state()
{
   local ax6_effective_state=${AX6_FW_EFFECTIVE_STATE:-/tmp/ax6-openclash-effective.state}
   local ax6_effective_tmp=\"${ax6_effective_state}.tmp.$$\"
   local ax6_raw_en_mode
   ax6_raw_en_mode=$(uci_get_config \"en_mode\")
   {
      printf 'en_mode=%s\\n' \"${ax6_raw_en_mode:-}\"
      printf 'ipv6_enable=%s\\n' \"${ipv6_enable:-0}\"
      printf 'ipv6_mode=%s\\n' \"${ipv6_mode:-0}\"
      printf 'enable_udp_proxy=%s\\n' \"${enable_udp_proxy:-1}\"
      printf 'enable_v6_udp_proxy=%s\\n' \"${enable_v6_udp_proxy:-0}\"
      printf 'fakeip_range=%s\\n' \"${fakeip_range:-0}\"
      printf 'fakeip_range6=%s\\n' \"${fakeip_range6:-0}\"
      printf 'fake_ip_range6_enable=%s\\n' \"${fake_ip_range6_enable:-0}\"
      printf 'router_self_proxy=%s\\n' \"${router_self_proxy:-1}\"
      printf 'enable_redirect_dns=%s\\n' \"${enable_redirect_dns:-1}\"
   } > \"$ax6_effective_tmp\" 2>/dev/null && chmod 644 \"$ax6_effective_tmp\" 2>/dev/null && mv -f \"$ax6_effective_tmp\" \"$ax6_effective_state\" 2>/dev/null
   rm -f \"$ax6_effective_tmp\" 2>/dev/null
}
"""
OLD_OUTER = '''   if [ -n "$en_mode_tun" ] || [ "$ipv6_mode" -eq 2 ] || [ "$ipv6_mode" -eq 3 ]; then
      check_mod "tun"
'''
NEW_OUTER = '''   # AX6 IPv6 TUN startup guard v1: match helper/fw-check ipv6_enable semantics.
   if [ -n "$en_mode_tun" ] || { [ "$ipv6_enable" = "1" ] && { [ "$ipv6_mode" -eq 2 ] || [ "$ipv6_mode" -eq 3 ]; }; }; then
      check_mod "tun"
'''
OLD_INNER = '''         if [ "$ipv6_mode" -eq 2 ] || [ "$ipv6_mode" -eq 3 ]; then
            ip -6 route add default dev utun table "$PROXY_ROUTE_TABLE"
'''
NEW_INNER = '''         if [ "$ipv6_enable" = "1" ] && { [ "$ipv6_mode" -eq 2 ] || [ "$ipv6_mode" -eq 3 ]; }; then
            ip -6 route add default dev utun table "$PROXY_ROUTE_TABLE"
'''
RELOAD_HEAD = '''reload_service()
{
   get_config
'''
LOCK_HELPER = '''# Wall-clock jumps must never extend a firewall reload lock wait. The
# caller's locals carry the same start through fd 9, preparation and fd 8.
# Reserve about 40s of fw4's 90s include timeout for actual apply and exit.
ax6_fw4_budget_ok()
{
   local ax6_now ax6_unused ax6_value
   if ! read -r ax6_now ax6_unused < /proc/uptime; then
      LOG_WARN "AX6 firewall reload: no uptime"
      return 1
   fi
   ax6_now=${ax6_now%%.*}
   if [ -z "${ax6_fw4_start:-}" ]; then
      ax6_fw4_start=${AX6_FW4_STARTED-$ax6_now}
   fi
   for ax6_value in "$ax6_now" "$ax6_fw4_start"; do
      case "$ax6_value" in
         ''|*[!0-9]*|0?*|??????????*)
            LOG_WARN "AX6 firewall reload: invalid monotonic timestamp"
            return 1
            ;;
      esac
   done
   if [ "$ax6_now" -lt "${ax6_fw4_last:-$ax6_fw4_start}" ] || [ $((ax6_now - ax6_fw4_start)) -ge 50 ]; then
      LOG_WARN "AX6 firewall reload: lock budget exhausted or clock regressed"
      return 1
   fi
   ax6_fw4_last=$ax6_now
}
'''
LOCK_BLOCK = '''   # AX6 reload serialization v1: serialize watchdog / fw4 include / manual
   # reloads; fd 9 is process-held and released when this init process exits.
   # Reject unrecognized requests before get_config publishes a new identity.
   case "$#:${1:-}" in
      1:firewall|1:manual|1:revert|1:restore) ;;
      *) LOG_WARN "AX6 reload: expected firewall, manual, revert or restore"; return 64 ;;
   esac
   local ax6_fw4_start= ax6_fw4_last= ax6_reload_lock_try=0
   local ax6_fresh_state=0
   [ "${1:-}" != restore ] || ax6_fresh_state=restore
   if ! command -v flock >/dev/null 2>&1; then
      LOG_WARN "AX6 reload lock unavailable: missing flock"
      return 1
   fi
   if [ "${1:-}" = firewall ]; then
      ax6_fw4_budget_ok || return 1
   fi
   exec 9>>/tmp/ax6-openclash-reload.lock || return 1
   while ! flock -n 9; do
      ax6_reload_lock_try=$((ax6_reload_lock_try + 1))
      if [ "$ax6_reload_lock_try" -ge 120 ]; then
         LOG_OUT "AX6 reload lock timeout after ~120s"
         exec 9>&-
         return 1
      fi
      if [ -n "$ax6_fw4_start" ] && ! ax6_fw4_budget_ok; then
         exec 9>&-
         return 1
      fi
      sleep 1
   done
   if [ -n "$ax6_fw4_start" ] && ! ax6_fw4_budget_ok; then
      exec 9>&-
      return 1
   fi
   [ ! -e /etc/ax6-openclash-transaction/state ] && [ ! -L /etc/ax6-openclash-transaction/state ] || return 1
   # A subscription may have waited behind another stop/start. Reject
   # superseded work before get_config publishes a new request.
   if [ "${AX6_SUB_CORE_PID+x}" = x ]; then
      case "$1" in revert|restore) ;; *) return 1 ;; esac
      case "$AX6_SUB_CORE_PID" in ''|0*|1|*[!0-9]*) return 1 ;; esac
      [ "${AX6_JOB_STOP_EXPECTED+x}" = x ] && ax6_job_stop_matches &&
         [ "$(pidof clash)" = "$AX6_SUB_CORE_PID" ] || return 1
   fi
'''


NEW_RELOAD_HEAD = "reload_service()\n{\n" + LOCK_BLOCK + "   get_config\n"


def die(msg):
    sys.stderr.write(msg + "\n")
    raise SystemExit(2)


def check(text):
    if text.count(GUARD_MARKER) != 1:
        die("inject-startup-guards: IPv6 guard marker missing/duplicated")
    if text.count(NEW_OUTER) != 1:
        die("inject-startup-guards: guarded outer TUN condition missing/duplicated")
    # The later serialization pass replaces both inline policy writers
    # with the shared, checked IPv4/IPv6 implementation.
    if "# AX6 apply serialization v1 begin" in text:
        checked = "\n         ax6_reload_reassert_tun_policy || return $?\n"
        if (text.count(checked) != 1 or NEW_INNER in text or
                text.count("ax6_reload_reassert_tun_policy()\n{") != 1 or
                text.count('      case "${ipv6_mode:-0}" in 2|3) need6=1 ;; esac') != 1):
            die("inject-startup-guards: shared IPv6 policy guard missing/duplicated")
    elif text.count(NEW_INNER) != 1:
        die("inject-startup-guards: guarded inner IPv6 policy condition missing/duplicated")
    if text.count(OLD_OUTER) or text.count(OLD_INNER):
        die("inject-startup-guards: unguarded check_core_status condition still present")
    if text.count(LOCK_MARKER) != 1 or text.count(LOCK_BLOCK) != 1 or text.count(LOCK_HELPER) != 1:
        die("inject-startup-guards: reload serialization block missing/duplicated")
    if text.count(NEW_RELOAD_HEAD) != 1:
        die("inject-startup-guards: locked reload_service header missing/duplicated")
    state_legacy = text.count(STATE_FN) == 1
    state_generation = (text.count("# AX6 state generation v1 begin") == 1 and
                        text.count("ax6_mark_effective_state_applied()") == 1)
    if text.count(STATE_MARKER) != 1 or not (state_legacy or state_generation):
        die("inject-startup-guards: effective state publisher missing/duplicated")
    if text.count("ax6_publish_effective_state") != 2:
        die("inject-startup-guards: effective state publisher must be defined once and called from get_config once")
    if text.count(GET_CONFIG_HEAD) != 1 or text.count(NEW_GET_CONFIG_END) != 1:
        die("inject-startup-guards: get_config state anchor missing/duplicated")
    if text.count(GET_CONFIG_END):
        die("inject-startup-guards: unmodified get_config end still present")
    return 0


def apply(text):
    if GUARD_MARKER in text or LOCK_MARKER in text:
        check(text)
        return text
    if text.count(OLD_OUTER) != 1 or text.count(OLD_INNER) != 1:
        die("inject-startup-guards: IPv6 TUN condition anchors missing/ambiguous")
    if text.count(RELOAD_HEAD) != 1:
        die("inject-startup-guards: reload_service header anchor missing/ambiguous")
    if text.count(GET_CONFIG_HEAD) != 1 or text.count(GET_CONFIG_END) != 1:
        die("inject-startup-guards: get_config state anchors missing/ambiguous")
    out = text.replace(OLD_OUTER, NEW_OUTER, 1).replace(OLD_INNER, NEW_INNER, 1)
    out = out.replace(RELOAD_HEAD, LOCK_HELPER + NEW_RELOAD_HEAD, 1)
    out = out.replace(GET_CONFIG_HEAD, STATE_FN + GET_CONFIG_HEAD, 1)
    out = out.replace(GET_CONFIG_END, NEW_GET_CONFIG_END, 1)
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
            check(text)
            print("inject-startup-guards: check PASS")
            return 0
        out = apply(text)
    except SystemExit:
        return 2
    if out == text:
        print("inject-startup-guards: already applied")
        return 0
    directory = os.path.dirname(os.path.abspath(target))
    fd, tmp = tempfile.mkstemp(prefix=".openclash-guards.", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(out)
        os.chmod(tmp, os.stat(target).st_mode & 0o7777)
        os.replace(tmp, target)
        tmp = None
    finally:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    print("inject-startup-guards: applied")
    return 0


if __name__ == "__main__":
    sys.exit(main())
