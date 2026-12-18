#!/usr/bin/env python3
"""Inject the AX6 IPv4/IPv6 TUN reload policy reassert into OpenClash's init.

The R-11 v2 reload path calls revert_firewall (which deletes IPv4 and IPv6
TUN policy state) and then ax6_proxy_apply_firewall (set_firewall), which
does not re-add that policy. This helper restores it after the synchronous
set_firewall in both reload branches.

Usage:
  inject-openclash-v6-tun-reload-fix.py apply <openclash-init>
  inject-openclash-v6-tun-reload-fix.py check <openclash-init>
"""
import os
import re
import sys
import tempfile

BEGIN = "# AX6 TUN policy reassert v3 begin"
END = "# AX6 TUN policy reassert v3 end"
OLD_REVERT_1887 = '   ip -6 rule del iif lo to "$fakeip_range6" lookup "$PROXY_ROUTE_TABLE" pref 1887\n'
NEW_REVERT_1887 = '   ax6_cleanup_owned_1887\n'
OLD_HELPER = "ax6_reload_reassert_ipv6_tun_policy"
OLD_V2_MARKER = "# AX6 TUN policy reassert v2 begin"
HELPER = '''# AX6 TUN policy reassert v3 begin
# AX6 R-11 v2 reload_service calls revert_firewall (which deletes IPv4/IPv6
# TUN policy state) and then set_firewall (which only re-adds nft rules).
# Reassert TUN policy after every firewall/manual reload:
#   IPv4 (when en_mode_tun is set): default dev utun + fwmark 1888 + throw routes
#   IPv6 (ipv6_mode 2|3): default dev utun + fwmark 1888 + conditional fake-ip6 1887
ax6_proxy_throw_overlap()
{
   local f=$1 t=$2 flen tlen plen rem mask
   local f1 f2 f3 f4 t1 t2 t3 t4 r1 r2 oct
   [ "$f" = "0" ] && return 1
   case "$f" in */*/*) return 1;; */*) flen=${f#*/}; f=${f%/*};; *) flen=32;; esac
   case "$t" in */*/*) return 1;; */*) tlen=${t#*/}; t=${t%/*};; *) tlen=32;; esac
   case "$flen" in ''|*[!0-9]*|0?*) return 1;; esac
   case "$tlen" in ''|*[!0-9]*|0?*) return 1;; esac
   [ "$flen" -le 32 ] && [ "$tlen" -le 32 ] || return 1
   # RT-07 + PERF-U1: pure-POSIX 0-fork strict 4-octet parser (0..255, no leading zeros,
   # no extra/missing dots, validates all 4 octets even when plen < 32).
   f1=${f%%.*}; r1=${f#*.}; [ "$r1" != "$f" ] || return 1
   f2=${r1%%.*}; r2=${r1#*.}; [ "$r2" != "$r1" ] || return 1
   f3=${r2%%.*}; f4=${r2#*.}; [ "$f4" != "$r2" ] || return 1
   case "$f4" in *.*) return 1;; esac
   t1=${t%%.*}; r1=${t#*.}; [ "$r1" != "$t" ] || return 1
   t2=${r1%%.*}; r2=${r1#*.}; [ "$r2" != "$r1" ] || return 1
   t3=${r2%%.*}; t4=${r2#*.}; [ "$t4" != "$r2" ] || return 1
   case "$t4" in *.*) return 1;; esac
   for oct in "$f1" "$f2" "$f3" "$f4" "$t1" "$t2" "$t3" "$t4"; do
      case "$oct" in ''|*[!0-9]*|0?*) return 1;; esac
      [ "$oct" -le 255 ] || return 1
   done
   if [ "$flen" -le "$tlen" ]; then plen=$flen; else plen=$tlen; fi
   [ "$plen" -eq 0 ] && return 0
   if [ "$plen" -lt 8 ]; then
      mask=$((256 - (1 << (8 - plen))))
      [ $((f1 & mask)) -eq $((t1 & mask)) ] && return 0 || return 1
   fi
   [ "$f1" -eq "$t1" ] || return 1
   rem=$((plen - 8)); [ "$rem" -eq 0 ] && return 0
   if [ "$rem" -lt 8 ]; then
      mask=$((256 - (1 << (8 - rem))))
      [ $((f2 & mask)) -eq $((t2 & mask)) ] && return 0 || return 1
   fi
   [ "$f2" -eq "$t2" ] || return 1
   rem=$((plen - 16)); [ "$rem" -eq 0 ] && return 0
   if [ "$rem" -lt 8 ]; then
      mask=$((256 - (1 << (8 - rem))))
      [ $((f3 & mask)) -eq $((t3 & mask)) ] && return 0 || return 1
   fi
   [ "$f3" -eq "$t3" ] || return 1
   rem=$((plen - 24)); [ "$rem" -eq 0 ] && return 0
   if [ "$rem" -lt 8 ]; then
      mask=$((256 - (1 << (8 - rem))))
      [ $((f4 & mask)) -eq $((t4 & mask)) ] && return 0 || return 1
   fi
   [ "$f4" -eq "$t4" ]
}

ax6_cleanup_owned_1887()
{
   local ax6_dst
   ip -6 rule show 2>/dev/null | awk '
      $1 == "1887:" {
         ok = 1; dst = "";
         for (i = 2; i <= NF; i++) {
            if ($i == "from" && $(i+1) == "all") { i++ }
            else if ($i == "to") { dst = $(i+1); i++ }
            else if ($i == "iif" && $(i+1) == "lo") { i++ }
            else if ($i == "lookup" && ($(i+1) == "354" || $(i+1) == "0x162")) { i++ }
            else { ok = 0; break }
         }
         if (ok && dst != "") print dst
      }' | while IFS= read -r ax6_dst; do
      case "$ax6_dst" in ''|*[!0-9a-fA-F:/]*) continue ;; esac
      ip -6 rule del iif lo to "$ax6_dst" table "$PROXY_ROUTE_TABLE" pref 1887 2>/dev/null
   done
}
ax6_reload_reassert_tun_policy()
{
   local need4=0 need6=0
   [ -n "${en_mode_tun:-}" ] && need4=1
   if [ "${ipv6_enable:-0}" = "1" ]; then
      case "${ipv6_mode:-0}" in 2|3) need6=1 ;; esac
   fi
   [ "$need4" = 1 ] || [ "$need6" = 1 ] || return 0
   pidof clash >/dev/null 2>&1 || return 0
   ip link show utun >/dev/null 2>&1 || {
      LOG_WARN "AX6 TUN policy: utun missing; skip restore"
      return 0
   }
   if [ "$need4" = 1 ]; then
      ip route replace default dev utun table "$PROXY_ROUTE_TABLE" || {
         LOG_ERROR "AX6 TUN policy: IPv4 route restore failed"
         return 1
      }
      while ip rule del fwmark "$PROXY_FWMARK" table "$PROXY_ROUTE_TABLE" 2>/dev/null; do :; done
      ip rule add fwmark "$PROXY_FWMARK" table "$PROXY_ROUTE_TABLE" pref 1888 || {
         LOG_ERROR "AX6 TUN policy: IPv4 fwmark rule restore failed"
         return 1
      }
      proxy_throw_route_add "$fakeip_range" || {
         LOG_ERROR "AX6 TUN policy: IPv4 throw routes restore failed"
         return 1
      }
      local ax6_throw_dump ax6_cidr ax6_missing_throw=0
      ax6_throw_dump=$(ip route show table "$PROXY_ROUTE_TABLE" 2>/dev/null)
      for ax6_cidr in $PROXY_THROW_NETS; do
         ax6_proxy_throw_overlap "$fakeip_range" "$ax6_cidr" && continue
         printf '%s\n' "$ax6_throw_dump" | grep -Fq "throw $ax6_cidr" || ax6_missing_throw=1
      done
      [ "$ax6_missing_throw" = 0 ] || {
         LOG_ERROR "AX6 TUN policy: IPv4 throw routes restore incomplete"
         return 1
      }
   fi
   if [ "$need6" = 1 ]; then
      ip -6 route replace default dev utun table "$PROXY_ROUTE_TABLE" || {
         LOG_ERROR "AX6 TUN policy: IPv6 route restore failed"
         return 1
      }
      while ip -6 rule del fwmark "$PROXY_FWMARK" table "$PROXY_ROUTE_TABLE" 2>/dev/null; do :; done
      ip -6 rule add fwmark "$PROXY_FWMARK" table "$PROXY_ROUTE_TABLE" pref 1888 || {
         LOG_ERROR "AX6 TUN policy: IPv6 fwmark rule restore failed"
         return 1
      }
      if [ "$fake_ip_range6_enable" = "1" ] && { [ "$router_self_proxy" = "1" ] || { [ "$enable_redirect_dns" != "2" ] && [ "$en_mode" = "fake-ip" ]; }; }; then
         ax6_cleanup_owned_1887
         ip -6 rule add iif lo to "$fakeip_range6" lookup "$PROXY_ROUTE_TABLE" pref 1887 || {
            LOG_ERROR "AX6 TUN policy: fake-ip6 rule restore failed"
            return 1
         }
      fi
   fi
   return 0
}
# AX6 TUN policy reassert v3 end

'''
OLD_PROXY_THROW_ADD = '''proxy_throw_route_add()
{
   local cidr fakeprefix
   fakeprefix=$(echo "$1" | cut -d'/' -f1 | cut -d'.' -f1,2)
   for cidr in $PROXY_THROW_NETS; do
      [ "$(echo "$cidr" | cut -d'.' -f1,2)" = "$fakeprefix" ] && continue
      ip route replace throw "$cidr" table "$PROXY_ROUTE_TABLE" 2>/dev/null
   done
}
'''
NEW_PROXY_THROW_ADD = '''proxy_throw_route_add()
{
   local cidr
   for cidr in $PROXY_THROW_NETS; do
      ax6_proxy_throw_overlap "$1" "$cidr" && continue
      ip route replace throw "$cidr" table "$PROXY_ROUTE_TABLE" 2>/dev/null
   done
}
'''

RELOAD_HEADER = "reload_service()\n{\n"
APPLY_LINE = "      ax6_proxy_apply_firewall || return $?\n"
CALL_LINE = "      ax6_reload_reassert_tun_policy || return $?\n"


def die(msg):
    sys.stderr.write(msg + "\n")
    raise SystemExit(2)


def reload_span(text):
    if text.count(RELOAD_HEADER) != 1:
        die("inject-openclash-tun: reload_service header absent/changed")
    m = re.search(r"^reload_service\(\)\n\{\n", text, re.M)
    if not m:
        die("inject-openclash-tun: reload_service header absent")
    n = re.search(r"^[A-Za-z_][A-Za-z0-9_]*\(\)\n\{\n", text[m.end():], re.M)
    if not n:
        die("inject-openclash-tun: reload_service end anchor absent")
    return m.start(), m.end(), m.end() + n.start()


def check(text):
    if text.count(BEGIN) != 1 or text.count(END) != 1:
        die("inject-openclash-tun: helper begin/end marker missing/duplicated")
    if text.count(HELPER) != 1:
        die("inject-openclash-tun: helper body missing/drifted (exact-text check)")
    if text.count("ax6_reload_reassert_tun_policy()\n{") != 1:
        die("inject-openclash-tun: helper function missing/duplicated")
    if text.count("ax6_proxy_throw_overlap()\n{") != 1:
        die("inject-openclash-tun: throw CIDR coverage helper missing/duplicated")
    if text.count("ax6_cleanup_owned_1887()\n{") != 1:
        die("inject-openclash-tun: owned-1887 cleanup helper missing/duplicated")
    if text.count(NEW_PROXY_THROW_ADD) != 1 or text.count(OLD_PROXY_THROW_ADD):
        die("inject-openclash-tun: upstream proxy_throw_route_add not patched exactly once")
    if OLD_HELPER in text or OLD_V2_MARKER in text:
        die("inject-openclash-tun: older helper (v1/v2) is present; refusing mixed helpers")
    if text.count('\n' + NEW_REVERT_1887) != 1 or text.count(OLD_REVERT_1887):
        die("inject-openclash-tun: revert_firewall stale-1887 cleanup missing/duplicated")
    start, body_start, end = reload_span(text)
    body = text[body_start:end]
    if body.count(APPLY_LINE) != 2:
        die("inject-openclash-tun: reload_service apply call count drifted")
    if body.count(CALL_LINE) != 2:
        die("inject-openclash-tun: helper call count in reload_service is not 2")
    if body.count(APPLY_LINE + CALL_LINE) != 2:
        die("inject-openclash-tun: helper call must immediately follow each reload apply")
    if text.find(BEGIN) >= start:
        die("inject-openclash-tun: helper is not before reload_service")
    return 0


def apply(text):
    if OLD_HELPER in text or OLD_V2_MARKER in text:
        die("inject-openclash-tun: older helper (v1/v2) is present; build from an unpatched init")
    if BEGIN in text:
        check(text)
        return text
    if text.count(OLD_PROXY_THROW_ADD) == 1:
        text = text.replace(OLD_PROXY_THROW_ADD, NEW_PROXY_THROW_ADD, 1)
    elif text.count(NEW_PROXY_THROW_ADD) != 1:
        die("inject-openclash-tun: upstream proxy_throw_route_add anchor missing/ambiguous")
    start, body_start, end = reload_span(text)
    body = text[body_start:end]
    if body.count(APPLY_LINE) != 2:
        die("inject-openclash-tun: reload_service apply anchor count is not 2")
    new_body = body.replace(APPLY_LINE, APPLY_LINE + CALL_LINE)
    new_text = text[:start] + HELPER + text[start:body_start] + new_body + text[end:]
    if new_text.count(OLD_REVERT_1887) != 1:
        die("inject-openclash-tun: revert_firewall 1887 anchor missing/ambiguous")
    new_text = new_text.replace(OLD_REVERT_1887, NEW_REVERT_1887, 1)
    check(new_text)
    return new_text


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
    if mode == "check":
        try:
            check(text)
        except SystemExit:
            return 2
        print("inject-openclash-tun: check PASS")
        return 0
    try:
        new_text = apply(text)
    except SystemExit:
        return 2
    if new_text == text:
        print("inject-openclash-tun: already applied")
        return 0
    directory = os.path.dirname(os.path.abspath(target))
    fd, tmp = tempfile.mkstemp(prefix=".openclash-tunfix.", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(new_text)
        os.chmod(tmp, os.stat(target).st_mode & 0o7777)
        os.replace(tmp, target)
        tmp = None
    finally:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    print("inject-openclash-tun: applied")
    return 0


if __name__ == "__main__":
    sys.exit(main())
