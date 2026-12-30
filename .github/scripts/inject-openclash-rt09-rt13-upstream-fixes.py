#!/usr/bin/env python3
"""AX6 RT-09/RT-13 upstream compatibility fixes for the OpenClash init script.

Build-time only, fail-closed transformer. It runs after the existing AX6
OpenClash injectors (the anchors are unchanged by them).

RT-09 (router-origin IPv6 fake-IP):
  1. Upstream writes the IPv6 fake-IP TCP redirect (`ip6 ... fakeip_range6`)
     into the IPv4-only `openclash_output` chain, where it can never match
     (0 packets). Write it to `openclash_output_v6` instead.
  2. `wan_ip6s` is built from every `inet6 addr` reported by `ifconfig`,
     including the `utun` /126 that overlaps `fakeip_range6`. Those addresses
     are added to `@localnetwork6`, whose return rules then bypass the fake-IP
     redirect. Exclude `utun*` interface addresses.

RT-13 (fd leaks in the background subscription update):
  `config_choose` backgrounds `/usr/share/openclash/openclash.sh` while the
  init/procd process holds fd 8 (apply lock), fd 9 (reload lock) and fd 1000
  (procd_lock). Close those descriptors in the background child so a long
  subscription download cannot keep procd_lock.

Usage:
  inject-openclash-rt09-rt13-upstream-fixes.py apply <openclash-init>
  inject-openclash-rt09-rt13-upstream-fixes.py check <openclash-init>
"""
import os
import stat
import sys
import tempfile

# RT-09: IPv6 fake-IP TCP redirect chain (upstream e553e82 / 0.48.002).
RT09_V6_OLD = (
    '               nft add rule inet fw4 openclash_output ip6 nexthdr {tcp} '
    'ip6 daddr { "$fakeip_range6" } counter redirect to "$proxy_port"\n'
)
RT09_V6_NEW = (
    '               # AX6 RT-09: IPv6 fake-ip TCP redirect belongs to openclash_output_v6.\n'
    '               nft add rule inet fw4 openclash_output_v6 ip6 nexthdr {tcp} '
    'ip6 daddr { "$fakeip_range6" } counter redirect to "$proxy_port"\n'
)

# RT-09: @localnetwork6 address source. Exclude utun* (the fake-ip6 /126 lives there).
RT09_WAN_OLD = (
    "   wan_ip6s=$(ifconfig | grep 'inet6 addr' | awk '{print $3}' 2>/dev/null)\n"
)
RT09_WAN_NEW = (
    "   # AX6 RT-09: exclude utun* from @localnetwork6 (fake-ip6 /126 overlaps fakeip_range6).\n"
    "   wan_ip6s=$(ifconfig 2>/dev/null | awk '/^[^[:space:]]/ { iface=$1 } "
    "/inet6 addr/ && iface !~ /^utun/ { print $3 }' 2>/dev/null)\n"
)

# RT-13: close apply(8)/reload(9)/procd_lock(1000) in the background subscription child.
RT13_OLD = '      /usr/share/openclash/openclash.sh "$RAW_CONFIG_FILE" &\n'
RT13_NEW = (
    '      # AX6 RT-13: do not leak apply(8)/reload(9)/procd_lock(1000) fds to the background subscription script.\n'
    '      ( ax6_close_fd_if_open 8; ax6_close_fd_if_open 9; ax6_close_fd_if_open 1000; /usr/share/openclash/openclash.sh "$RAW_CONFIG_FILE" ) &\n'
)

TRANSFORMS = (
    ("RT-09 IPv6 fake-ip redirect chain", RT09_V6_OLD, RT09_V6_NEW),
    ("RT-09 utun @localnetwork6 exclusion", RT09_WAN_OLD, RT09_WAN_NEW),
    ("RT-13 config_choose background fds", RT13_OLD, RT13_NEW),
)


def die(msg):
    sys.stderr.write(msg + "\n")
    raise SystemExit(2)


def check(text):
    for label, old, new in TRANSFORMS:
        if text.count(new) != 1:
            die("inject-rt09-rt13: %s patched anchor missing/duplicated" % label)
        if old in text:
            die("inject-rt09-rt13: %s unpatched anchor still present" % label)
    if "openclash_output ip6 nexthdr" in text:
        die("inject-rt09-rt13: an IPv6 fake-ip redirect still targets the IPv4 openclash_output chain")
    # Exactly one background subscription dispatch may exist; both the original
    # and patched forms carry the quoted config argument.
    if text.count('/usr/share/openclash/openclash.sh "$RAW_CONFIG_FILE"') != 1:
        die("inject-rt09-rt13: config_choose subscription dispatch drifted")
    return 0


def apply(text):
    if all(new in text for _, _, new in TRANSFORMS):
        check(text)
        return text
    for label, old, new in TRANSFORMS:
        if new in text and old not in text:
            continue
        if text.count(old) != 1:
            die("inject-rt09-rt13: %s anchor untouched or ambiguous" % label)
        text = text.replace(old, new, 1)
    check(text)
    return text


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
        print("inject-rt09-rt13: check PASS")
        return 0
    try:
        out = apply(text)
    except SystemExit:
        return 2
    if out == text:
        print("inject-rt09-rt13: already applied")
        return 0
    directory = os.path.dirname(os.path.abspath(target))
    fd, tmp = tempfile.mkstemp(prefix=".openclash-rt0913.", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(out)
        os.chmod(tmp, stat.S_IMODE(os.stat(target).st_mode))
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
    print("inject-rt09-rt13: applied")
    return 0


if __name__ == "__main__":
    sys.exit(main())
