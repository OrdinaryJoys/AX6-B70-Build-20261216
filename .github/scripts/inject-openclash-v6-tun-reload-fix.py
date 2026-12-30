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
   local ax6_dst ax6_rules ax6_dsts
   ax6_rules=$(ip -6 rule show 2>/dev/null) || return 1
   ax6_dsts=$(printf '%s\\n' "$ax6_rules" | awk '
      $1 == "1887:" {
         ok = 1; dst = ""; lo = 0; table = 0; src = 0;
         for (i = 2; i <= NF; i++) {
            if ($i == "from" && $(i+1) == "all") { src++; i++ }
            else if ($i == "to") { dst = $(i+1); i++ }
            else if ($i == "iif" && $(i+1) == "lo") { lo++; i++ }
            else if ($i == "lookup" && ($(i+1) == "354" || $(i+1) == "0x162")) { table++; i++ }
            else { ok = 0; break }
         }
         if (ok && NF == 9 && src == 1 && lo == 1 && table == 1 && dst ~ /^[0-9a-fA-F:\\/]+$/) {
            if (++owned > 16) exit 1
            print dst
         }
      }') || return 1
   for ax6_dst in $ax6_dsts; do
      ip -6 rule del iif lo to "$ax6_dst" table "$PROXY_ROUTE_TABLE" pref 1887 2>/dev/null || return 1
   done
   return 0
}
ax6_tun_check_family()
{
   local routes rules expected= cidr check_fake=0
   routes=$(ip "$@" route show table "$PROXY_ROUTE_TABLE" 2>/dev/null) || return 1
   rules=$(ip "$@" rule show 2>/dev/null) || return 1
   if [ "$#" = 0 ]; then
      for cidr in $PROXY_THROW_NETS; do
         ax6_proxy_throw_overlap "$fakeip_range" "$cidr" && continue
         expected="$expected $cidr"
      done
   else
      check_fake=$need_fake
   fi
   # The table is dedicated to AX6. Reject duplicate selectors, partial
   # prefixes and a default on another interface, even after a successful add.
   printf '%s\\n' "$routes" "$rules" | awk -v expected="$expected" -v fake="$check_fake" -v dst="${fakeip_range6:-}" '
      # Compare all eight words and the prefix length, as fw-check.uc
      # does. Neither textual compression nor case identifies an address.
      function ipv6(s,  p, h, a, b, l, r, i, w, out) {
         if (split(tolower(s), p, "/") > 2 || p[1] ~ /:::/) return ""
         if (!index(s, "/")) p[2] = 128
         if (p[2] !~ /^[0-9]+$/ || length(p[2]) > 3 || p[2]+0 < 1 || p[2]+0 > 128) return ""
         if (split(p[1], h, "::") > 2) return ""
         l = h[1] == "" ? 0 : split(h[1], a, ":")
         r = h[2] == "" ? 0 : split(h[2], b, ":")
         if (index(s, "::") ? l+r >= 8 : l+r != 8) return ""
         for (i = 1; i <= 8; i++) {
            w = i <= l ? a[i] : (i > 8-r ? b[i-8+r] : "0")
            if (length(w) > 4 || w !~ /^[a-f0-9]+$/) return ""
            out = out substr("0000" w, length(w)+1)
         }
         return out "/" (p[2]+0)
      }
      BEGIN { if (fake) target = ipv6(dst) }
      $1 == "default" { defaults++; if ($2 == "dev" && $3 == "utun" && $0 !~ /linkdown|dead/) good++ }
      $1 == "throw" && $0 !~ /linkdown|dead|via|nexthop/ { throws[$2]++ }
      $1 == "1887:" && fake {
         fake_rules++
         if (NF == 9 && $2 == "from" && $3 == "all" && $4 == "to" && target != "" && ipv6($5) == target &&
             $6 == "iif" && $7 == "lo" && $8 == "lookup" &&
             ($9 == "354" || $9 == "0x162")) fake_owned++
      }
      $1 ~ /^[0-9]+:$/ {
         # A priority can be shared by unrelated rules. Count our mark
         # everywhere, including rules with a partial mask or wrong table.
         for (i = 2; i < NF; i++) {
            if ($i != "fwmark") continue
            n = split(tolower($(i+1)), parts, "/")
            if (parts[1] !~ /^(0x0*162|354)$/) continue
            matches++
            if (n != 1 && (n != 2 || parts[2] !~ /^(0xffffffff|4294967295)$/)) continue
            if (NF == 7 && $1 == "1888:" && $2 == "from" && $3 == "all" && i == 4 &&
                $6 == "lookup" && ($7 == "354" || $7 == "0x162")) marked++
         }
      }
      END {
         if (defaults != 1 || good != 1 || matches != 1 || marked != 1) exit 1
         if (fake && (fake_rules != 1 || fake_owned != 1)) exit 1
         n = expected == "" ? 0 : split(expected, nets, " ")
         for (i = 1; i <= n; i++) if (throws[nets[i]] != 1) exit 1
      }'
}
ax6_reload_reassert_tun_policy()
{
   local need4=0 need6=0 need_fake=0 removed
   [ -n "${en_mode_tun:-}" ] && need4=1
   if [ "${ipv6_enable:-0}" = "1" ]; then
      case "${ipv6_mode:-0}" in 2|3) need6=1 ;; esac
   fi
   [ "$need4" = 1 ] || [ "$need6" = 1 ] || return 0
   pidof clash >/dev/null 2>&1 || {
      LOG_WARN "AX6 TUN policy: core stopped during reload"
      return 1
   }
   ip link show utun >/dev/null 2>&1 || {
      LOG_WARN "AX6 TUN policy: required utun missing"
      return 1
   }
   if [ "$need4" = 1 ]; then
      ip route replace default dev utun table "$PROXY_ROUTE_TABLE" || {
         LOG_ERROR "AX6 TUN policy: IPv4 route restore failed"
         return 1
      }
      removed=0
      while ip rule del fwmark "$PROXY_FWMARK" table "$PROXY_ROUTE_TABLE" pref 1888 2>/dev/null; do
         removed=$((removed + 1))
         [ "$removed" -lt 16 ] || return 1
      done
      ip rule add fwmark "$PROXY_FWMARK" table "$PROXY_ROUTE_TABLE" pref 1888 || {
         LOG_ERROR "AX6 TUN policy: IPv4 fwmark rule restore failed"
         return 1
      }
      proxy_throw_route_add "$fakeip_range" || {
         LOG_ERROR "AX6 TUN policy: IPv4 throw routes restore failed"
         return 1
      }
      ax6_tun_check_family || {
         LOG_ERROR "AX6 TUN policy: IPv4 route or rule restore incomplete"
         return 1
      }
   fi
   if [ "$need6" = 1 ]; then
      ip -6 route replace default dev utun table "$PROXY_ROUTE_TABLE" || {
         LOG_ERROR "AX6 TUN policy: IPv6 route restore failed"
         return 1
      }
      removed=0
      while ip -6 rule del fwmark "$PROXY_FWMARK" table "$PROXY_ROUTE_TABLE" pref 1888 2>/dev/null; do
         removed=$((removed + 1))
         [ "$removed" -lt 16 ] || return 1
      done
      ip -6 rule add fwmark "$PROXY_FWMARK" table "$PROXY_ROUTE_TABLE" pref 1888 || {
         LOG_ERROR "AX6 TUN policy: IPv6 fwmark rule restore failed"
         return 1
      }
      if [ "$fake_ip_range6_enable" = "1" ] && { [ "$router_self_proxy" = "1" ] || { [ "$enable_redirect_dns" != "2" ] && [ "$en_mode" = "fake-ip" ]; }; }; then
         need_fake=1
         ax6_cleanup_owned_1887 || return 1
         ip -6 rule add iif lo to "$fakeip_range6" lookup "$PROXY_ROUTE_TABLE" pref 1887 || {
            LOG_ERROR "AX6 TUN policy: fake-ip6 rule restore failed"
            return 1
         }
      fi
      ax6_tun_check_family -6 || {
         LOG_ERROR "AX6 TUN policy: IPv6 route or rule restore incomplete"
         return 1
      }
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
   local cidr failed=0
   for cidr in $PROXY_THROW_NETS; do
      ax6_proxy_throw_overlap "$1" "$cidr" && continue
      ip route replace throw "$cidr" table "$PROXY_ROUTE_TABLE" 2>/dev/null || failed=1
   done
   return "$failed"
}
'''

RELOAD_HEADER = "reload_service()\n{\n"
APPLY_LINE = "      ax6_proxy_apply_firewall || return $?\n"
CALL_LINE = "      ax6_reload_reassert_tun_policy || return $?\n"
# Only the two synchronous reloads tear down policy in revert_firewall.
# Use a function-local flag so check_core_status keeps its own confirmation.
RELOAD_TRANSACTION = (
    "      local ax6_defer_stamp=1\n" + APPLY_LINE + CALL_LINE +
    "      pidof clash >/dev/null 2>&1 || return 1\n"
    "      ax6_mark_effective_state_applied || return $?\n"
)


# The upstream conditional falls through with status 0 when the core
# vanishes. Explicitly disabled service is the only intentional no-op.
RELOAD_BRANCHES = {
    f'   if pidof clash >/dev/null && [ "$enable" == "1" ] && [ "$1" == "{mode}" ]; then\n':
    f'   if [ "$1" = "{mode}" ]; then\n'
    '      [ "$enable" != 0 ] || return 0\n'
    '      if [ "$enable" != 1 ] || ! pidof clash >/dev/null 2>&1; then\n'
    '         LOG_WARN "AX6 reload: enabled core unavailable or unknown configuration"\n'
    '         return 1\n'
    '      fi\n'
    for mode in ("firewall", "manual")
}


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
    if body.count(RELOAD_TRANSACTION) != 2:
        die("inject-openclash-tun: each deferred stamp must follow successful apply and policy repair")
    if any(body.count(new) != 1 or old in body for old, new in RELOAD_BRANCHES.items()):
        die("inject-openclash-tun: missing reload precondition")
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
    new_body = body.replace(APPLY_LINE, RELOAD_TRANSACTION)
    for old, new in RELOAD_BRANCHES.items():
        if new_body.count(old) != 1:
            die("inject-openclash-tun: reload precondition anchor drifted")
        new_body = new_body.replace(old, new)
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
    if mode == "check" and "# AX6 Guard V2 native ingress" in text:
        # This profile has no TUN, broad v4/v6 redirects or background
        # first download. Require the exact reviewed V2 service and checks.
        import runpy
        from pathlib import Path
        gate = Path(__file__).resolve().with_name('verify-ax6-guard-v2.py')
        runpy.run_path(str(gate))['pinned_init'](text)
        print('V2 native service verified')
        return 0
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
