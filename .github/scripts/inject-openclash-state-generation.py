#!/usr/bin/env python3
"""AX6 B82 effective-state generation/applied publisher.

- ax6_publish_effective_state writes 10 fields plus generation/applied/published_at.
  generation = sha256 of the 10-field payload. If the payload changed, applied is
  cleared; otherwise the previous applied value is preserved.
- ax6_mark_effective_state_applied (called by ax6_proxy_apply_firewall on success)
  records applied=generation atomically.
- On any write/chmod/mv failure the stale state is removed so fw-health falls
  back to UCI/YAML instead of trusting an old snapshot (A-07).
- fw-health can defer repair while generation != applied and published_at is
  newer than 120s (A-02); old state files without generation remain valid.
"""
import os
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

NEW_PUBLISH = BEGIN + '''
ax6_publish_effective_state()
{
   local ax6_effective_state=${AX6_FW_EFFECTIVE_STATE:-/tmp/ax6-openclash-effective.state}
   local ax6_effective_tmp="${ax6_effective_state}.tmp.$$"
   local ax6_raw_en_mode ax6_gen ax6_old_gen ax6_old_applied ax6_applied ax6_published_at
   AX6_EFFECTIVE_GEN=
   ax6_raw_en_mode=$(uci_get_config "en_mode")
   ax6_published_at=$(cut -d. -f1 /proc/uptime 2>/dev/null)
   case "$ax6_published_at" in ''|*[!0-9]*) ax6_published_at=0 ;; esac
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
   } > "$ax6_effective_tmp" 2>/dev/null
   if [ $? -ne 0 ] || [ ! -s "$ax6_effective_tmp" ]; then
      rm -f "$ax6_effective_tmp" "$ax6_effective_state" 2>/dev/null
      LOG_WARN "AX6 effective state publish failed; removed stale state"
      return 1
   fi
   ax6_gen=$(sha256sum "$ax6_effective_tmp" 2>/dev/null | cut -d' ' -f1)
   if [ -z "$ax6_gen" ]; then
      rm -f "$ax6_effective_tmp" "$ax6_effective_state" 2>/dev/null
      LOG_WARN "AX6 effective state generation failed; removed stale state"
      return 1
   fi
   ax6_old_gen=$(sed -n 's/^generation=//p' "$ax6_effective_state" 2>/dev/null | head -n 1)
   ax6_old_applied=$(sed -n 's/^applied=//p' "$ax6_effective_state" 2>/dev/null | head -n 1)
   ax6_applied=$ax6_old_applied
   [ "$ax6_old_gen" = "$ax6_gen" ] || ax6_applied=
   {
      printf 'generation=%s\\n' "$ax6_gen"
      printf 'applied=%s\\n' "$ax6_applied"
      printf 'published_at=%s\\n' "$ax6_published_at"
   } >> "$ax6_effective_tmp" 2>/dev/null
   if [ $? -ne 0 ] || ! chmod 644 "$ax6_effective_tmp" 2>/dev/null || ! mv -f "$ax6_effective_tmp" "$ax6_effective_state" 2>/dev/null; then
      rm -f "$ax6_effective_tmp" "$ax6_effective_state" 2>/dev/null
      LOG_WARN "AX6 effective state publish failed; removed stale state"
      return 1
   fi
   rm -f "$ax6_effective_tmp" 2>/dev/null
   AX6_EFFECTIVE_GEN="$ax6_gen"
   return 0
}
ax6_mark_effective_state_applied()
{
   local ax6_effective_state=${AX6_FW_EFFECTIVE_STATE:-/tmp/ax6-openclash-effective.state}
   local ax6_effective_tmp="${ax6_effective_state}.applied.$$"
   local ax6_expected_gen=${1:-${AX6_EFFECTIVE_GEN:-}}
   local ax6_gen
   [ -r "$ax6_effective_state" ] || return 0
   ax6_gen=$(sed -n 's/^generation=//p' "$ax6_effective_state" 2>/dev/null | head -n 1)
   [ -n "$ax6_gen" ] || return 0
   if [ -n "$ax6_expected_gen" ] && [ "$ax6_expected_gen" != "$ax6_gen" ]; then
      LOG_WARN "AX6 effective state superseded ($ax6_expected_gen != $ax6_gen); skip applied stamp"
      return 0
   fi
   sed "s/^applied=.*/applied=$ax6_gen/" "$ax6_effective_state" > "$ax6_effective_tmp" 2>/dev/null || { rm -f "$ax6_effective_tmp" 2>/dev/null; return 1; }
   chmod 644 "$ax6_effective_tmp" 2>/dev/null && mv -f "$ax6_effective_tmp" "$ax6_effective_state" 2>/dev/null || { rm -f "$ax6_effective_tmp" 2>/dev/null; return 1; }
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
   else
      ax6_mark_effective_state_applied
   fi
   return "$status"
}
'''


def die(msg):
    sys.stderr.write(msg + "\n")
    raise SystemExit(2)


def check(text):
    if text.count(BEGIN) != 1 or text.count(END) != 1:
        die("inject-state-generation: markers missing/duplicated")
    if text.count(NEW_PUBLISH) != 1 or text.count(NEW_APPLY) != 1:
        die("inject-state-generation: new publisher/wrapper missing or drifted")
    if text.count(OLD_PUBLISH) or text.count(OLD_APPLY):
        die("inject-state-generation: old publisher/wrapper still present")
    if text.count("ax6_mark_effective_state_applied()") != 1:
        die("inject-state-generation: mark-applied helper missing")
    return 0


def apply(text):
    if BEGIN in text:
        check(text)
        return text
    if text.count(OLD_PUBLISH) != 1 or text.count(OLD_APPLY) != 1:
        die("inject-state-generation: old anchors missing/ambiguous")
    out = text.replace(OLD_PUBLISH, NEW_PUBLISH, 1).replace(OLD_APPLY, NEW_APPLY, 1)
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
