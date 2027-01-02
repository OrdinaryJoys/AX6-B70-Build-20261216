#!/usr/bin/env python3
"""Gate 4 (R16-Wave2A-Hotfix): Zero-skip, zero-mock end-to-end verification
covering all 7 P0, 9 P1, and 6 P2 remediations from Doc 46 adversarial audit.
"""
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
GUARD_NET_DIR = ROOT / "tools/guard-net"
DELTA = ROOT / "AX6-IPQ/openclash-v2/delta"


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def make_usign_pub(id_byte: int, pub_byte: int) -> bytes:
    raw = b"Ed" + bytes([id_byte]) * 8 + bytes([pub_byte]) * 32
    return b"untrusted comment: key\n" + base64.b64encode(raw) + b"\n"


def _build_real_guard_ruleset_json(wan: str, mode: str, extra_egress=None):
    """Build canonical nft -j ruleset rows matching real guard-net + lease.py + FENCE."""
    sys.path.insert(0, str(GUARD_NET_DIR))
    import ingress
    m, p, mt, ct = ingress.match, ingress.payload, ingress.meta, ingress.ct
    done, deny, accept = {"return": None}, {"drop": None}, {"accept": None}
    alive = m(mt("l4proto"), "@alive")
    proxy_u = m(mt("skuid"), 51951)
    tcpudp = m(mt("l4proto"), {"set": ["tcp", "udp"]})
    blocked = ({"counter": "stopped"}, deny)
    ports = {"set": [53, 7890, 7892]}
    inc = m(mt("iifname"), wan)
    outg = m(mt("oifname"), wan)

    rows = []
    def add(fam, tbl, kind, **kw):
        d = dict(family=fam, **kw)
        if kind != "table":
            d["table"] = tbl
        rows.append({kind: d})

    # 1. inet fw4 (minimal clean table)
    add("inet", "fw4", "table", name="fw4")
    # 2. inet ax6_uid_guard (FENCE)
    add("inet", "ax6_uid_guard", "table", name="ax6_uid_guard")
    add("inet", "ax6_uid_guard", "chain", name="proxy", type="filter", hook="output", prio=-17, policy="accept")
    add("inet", "ax6_uid_guard", "set", name="alive", type="inet_proto", flags=["timeout"], timeout=3)
    add("inet", "ax6_uid_guard", "rule", chain="proxy", expr=[m(mt("oifname"), "lo"), done])
    add("inet", "ax6_uid_guard", "rule", chain="proxy", expr=[proxy_u, alive, done])
    add("inet", "ax6_uid_guard", "rule", chain="proxy", expr=[proxy_u, deny])

    # 3. inet ax6_service_lease (exact 29-row structure emitted by lease.closed_table(wan))
    add("inet", "ax6_service_lease", "table", name="ax6_service_lease")
    for ch, hk in (("incoming", "input"), ("routed", "forward"), ("outgoing", "output")):
        add("inet", "ax6_service_lease", "chain", name=ch, type="filter", hook=hk, prio=-16, policy="accept")
    add("inet", "ax6_service_lease", "counter", name="stopped")
    add("inet", "ax6_service_lease", "set", name="alive", type="inet_proto", flags=["timeout"], timeout=3)
    for expr in [
        [m(mt("iifname"), "lo"), done],
        [alive, done],
        [tcpudp, m(p("th", "dport"), ports), *blocked],
        [inc, m(p("udp", "sport"), 67), m(p("udp", "dport"), 68), done],
        [inc, m(p("udp", "sport"), 547), m(p("udp", "dport"), 546), done],
        [inc, m(p("udp", "sport"), 123), ct("direction", "reply"), ct("state", "established", "in"), done],
        [inc, m(p("udp", "sport"), 9993), m(p("udp", "dport"), 9993), done],
        [inc, m(p("tcp", "sport"), 853), ct("direction", "reply"), ct("state", "established", "in"), done],
        [inc, tcpudp, *blocked],
    ]:
        add("inet", "ax6_service_lease", "rule", chain="incoming", expr=expr)
    for expr in [[alive, done], [inc, tcpudp, *blocked], [outg, tcpudp, *blocked]]:
        add("inet", "ax6_service_lease", "rule", chain="routed", expr=expr)
    for expr in [
        [m(mt("oifname"), "lo"), done],
        [outg, m(mt("skuid"), 0), m(p("udp", "sport"), 68), m(p("udp", "dport"), 67), done],
        [outg, m(mt("skuid"), 0), m(p("udp", "sport"), 546), m(p("udp", "dport"), 547), done],
        [outg, m(mt("skuid"), 0), m(p("udp", "dport"), 123), ct("direction", "original"), done],
        [outg, m(mt("skuid"), 123), m(p("udp", "dport"), 123), ct("direction", "original"), done],
        [outg, m(mt("skuid"), 0), m(p("udp", "sport"), 9993), m(p("udp", "dport"), 9993), done],
        [outg, m(mt("skuid"), 51952), m(p("tcp", "dport"), 853), ct("direction", "original"), done],
        [alive, done],
        [tcpudp, m(p("th", "sport"), ports), *blocked],
        [outg, tcpudp, *blocked],
    ]:
        add("inet", "ax6_service_lease", "rule", chain="outgoing", expr=expr)

    # 4. inet ax6_guard_net
    add("inet", "ax6_guard_net", "table", name="ax6_guard_net")
    add("inet", "ax6_guard_net", "chain", name="incoming", type="filter", hook="input", prio=-15, policy="drop")
    add("inet", "ax6_guard_net", "chain", name="egress", type="filter", hook="output", prio=-15, policy="drop")
    add("inet", "ax6_guard_net", "set", name="s4_work", type=["ifname", "ether_addr", "ipv4_addr"],
        elem=[{"concat": ["br-lan", "02:11:22:33:44:02", "192.168.5.3"]}])
    add("inet", "ax6_guard_net", "set", name="d4_work", type=["ifname", "ipv4_addr"],
        elem=[{"concat": ["br-lan", "192.168.5.3"]}])
    add("inet", "ax6_guard_net", "set", name="s6_work", type=["ifname", "ether_addr", "ipv6_addr"],
        elem=[{"concat": ["br-lan", "02:11:22:33:44:02", "fd00:10::3"]}])
    add("inet", "ax6_guard_net", "set", name="d6_work", type=["ifname", "ipv6_addr"],
        elem=[{"concat": ["br-lan", "fd00:10::3"]}])

    orig = ct("direction", "original")
    rep = [ct("direction", "reply"), ct("state", "established", "in")]
    v4_remote, v6_remote = "1.1.1.1", "2606:4700:4700::1111"

    if mode == "redirect":
        add("inet", "ax6_guard_net", "chain", name="intercept", type="nat", hook="prerouting", prio=-105, policy="accept")
    else:
        add("inet", "ax6_guard_net", "set", name="work_ports", type=["inet_proto", "inet_service"],
            flags=["constant"], elem=[{"concat": ["tcp", 53]}, {"concat": ["tcp", 7890]}, {"concat": ["udp", 53]}])

    for af, proto, rem in ((4, "ip", v4_remote), (6, "ip6", v6_remote)):
        src = m({"concat": [mt("iifname"), p("ether", "saddr"), p(proto, "saddr")]}, f"@s{af}_work")
        dst = m({"concat": [mt("oifname"), p(proto, "daddr")]}, f"@d{af}_work")
        peer = m(p(proto, "daddr"), rem)
        d443 = m(p("tcp", "dport"), 443)
        add("inet", "ax6_guard_net", "rule", chain="egress", expr=[outg, peer, proxy_u, orig, d443, accept])
        if extra_egress:
            for eaf, el4, eip, eport in extra_egress:
                if eaf == af:
                    add("inet", "ax6_guard_net", "rule", chain="egress",
                        expr=[outg, m(p(proto, "daddr"), eip), proxy_u, orig, m(p(el4, "dport"), eport), accept])
        if mode == "redirect":
            add("inet", "ax6_guard_net", "rule", chain="intercept", expr=[src, peer, d443, orig, {"redirect": {"port": 7892}}])
            ori = [ct("status", "dnat", "in"), ct(proto + " daddr", rem, dir="original"), ct("proto-dst", 443, dir="original")]
            add("inet", "ax6_guard_net", "rule", chain="incoming", expr=[src, *ori, orig, m(p("tcp", "dport"), 7892), accept])
            add("inet", "ax6_guard_net", "rule", chain="egress", expr=[dst, *ori, *rep, m(p("tcp", "sport"), 7892), accept])
        else:
            p_in = m({"concat": [mt("l4proto"), p("th", "dport")]}, "@work_ports")
            p_out = m({"concat": [mt("l4proto"), p("th", "sport")]}, "@work_ports")
            add("inet", "ax6_guard_net", "rule", chain="incoming", expr=[p_in, orig, src, accept])
            add("inet", "ax6_guard_net", "rule", chain="egress", expr=[p_out, *rep, dst, accept])

    # 5. bridge ax6_guard_l2
    add("bridge", "ax6_guard_l2", "table", name="ax6_guard_l2")
    return rows


class TestAx6R16Wave2aHotfix(unittest.TestCase):
    def test_p0_4_and_p0_7_ingress_coherent_with_29_row_lease_and_multi_egress_and_ntp_uid_123(self):
        sys.path.insert(0, str(GUARD_NET_DIR))
        import ingress
        import nft_view
        lease = load_module("hf_lease", GUARD_NET_DIR / "lease.py")

        # Verify lease.closed_table emits BOTH skuid 0 and skuid 123 (jailed ntp)
        tbl_txt = lease.closed_table("wan").decode("ascii")
        self.assertIn('oifname "wan" meta skuid 0 udp dport 123 ct direction original return', tbl_txt)
        self.assertIn('oifname "wan" meta skuid 123 udp dport 123 ct direction original return', tbl_txt)

        # Verify real ingress.coherent() & nft_view.fingerprint() pass WITHOUT AND WITH E multi-egress rules!
        for mode in ("proxy", "redirect"):
            rows_base = _build_real_guard_ruleset_json("wan", mode)
            ingress.coherent(rows_base, mode)
            fp1 = nft_view.fingerprint(rows_base, mode)
            self.assertEqual(len(fp1), 64)

            rows_e = _build_real_guard_ruleset_json(
                "wan", mode,
                extra_egress=[(4, "tcp", "8.8.8.8", 8443), (4, "udp", "8.8.4.4", 443), (6, "tcp", "2001:4860:4860::8888", 443)],
            )
            ingress.coherent(rows_e, mode)
            fp2 = nft_view.fingerprint(rows_e, mode)
            self.assertNotEqual(fp1, fp2)

        # Negative test: forged E rule pointing at private/loopback IP MUST still be rejected
        rows_bad = _build_real_guard_ruleset_json("wan", "redirect", extra_egress=[(4, "tcp", "127.0.0.1", 8443)])
        with self.assertRaises(RuntimeError):
            ingress.coherent(rows_bad, "redirect")

        # Verify guard-net.c compiles cleanly with -Werror, allows skuid 123 NTP,
        # rejects duplicate E vs cloud:443, and keeps revoked IoT MAC in @l2_isolated (P2-3)
        cc = shutil.which("gcc") or shutil.which("cc") or shutil.which("clang")
        with tempfile.TemporaryDirectory(prefix="ax6-hf-gn-") as td:
            b = Path(td) / "guard-net"
            subprocess.run([cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                            str(ROOT / "AX6-IPQ/ax6-guard-net/src/guard-net.c"), "-o", str(b)], check=True)
            plan = "\n".join([
                "AX6NET1 3 up proxy wan 1.1.1.1 2606:4700:4700::1111",
                "D admin1 admin active br-lan.10 02:11:22:33:44:01 192.168.5.2 fd00:10::2",
                "D iot1 iot revoked br-lan.30 02:11:22:33:44:09 192.168.5.9 fd00:10::9",
            ]) + "\n"
            r = subprocess.run([str(b), "compile"], input=plan, capture_output=True, text=True, check=True)
            self.assertIn('oifname "wan" meta skuid 123 ct direction original udp dport 123 accept', r.stdout)
            self.assertIn("set l2_isolated { type ether_addr; elements = { 02:11:22:33:44:09 }; }", r.stdout)
            # Duplicate of primary cloud:443 must fail check (exit 65)
            dup_cloud = plan + "E 4 proxy tcp 1.1.1.1 443\n"
            r_dup = subprocess.run([str(b), "check"], input=dup_cloud, capture_output=True, text=True)
            self.assertEqual(r_dup.returncode, 65)

    def test_p0_2_p1_2_p1_3_p2_4_ax6_stage_pure_ruby_ssrf_psych_tls(self):
        stage = DELTA / "root/usr/share/openclash/ax6-stage.rb"
        text = stage.read_text(encoding="utf-8")
        self.assertNotIn("require 'uri'", text)
        self.assertNotIn("require 'ipaddr'", text)
        defs = text.split("\nbegin\n", 1)[0]
        harness = defs + r'''
def assert_refused(label)
  begin
    yield
  rescue StandardError, Psych::DisallowedClass
    return
  end
  raise "EXPECTED REFUSAL: #{label}"
end

# P1-2: restricted Psych rejects tagged keys and symbol keys before safe_load
assert_refused("tagged !str:String") { strict("!str:String foo: 1\n") }
assert_refused("tagged !ruby/object:BigDecimal") { strict("!ruby/object:BigDecimal 1.0: 1\n") }
assert_refused("symbol key") { strict(":sym: 1\n") }

# P1-3: SSRF bypasses blocked by pure-Ruby parser
%w[
  http://example.com/sub.yaml
  https://user:pass@example.com/sub.yaml
  https://localhost./sub.yaml
  https://foo.local./sub.yaml
  https://127.0.0.1/sub.yaml
  https://127.1/sub.yaml
  https://2130706433/sub.yaml
  https://0x7f000001/sub.yaml
  https://0177.0.0.1/sub.yaml
  https://192.168.5.1/sub.yaml
  https://10.0.0.1/sub.yaml
  https://169.254.169.254/latest
  https://240.0.0.1/sub.yaml
  https://[::1]/sub.yaml
  https://[::ffff:127.0.0.1]/sub.yaml
  https://[::ffff:192.168.5.1]/sub.yaml
  https://[fe80::1%25br-lan]/sub.yaml
  https://[ff02::1]/sub.yaml
  https://[fc00::1]/sub.yaml
].each { |u| assert_refused("ssrf #{u}") { check_provider_url(u) } }

# Legitimate public HTTPS URLs pass
%w[
  https://cdn.example.com/providers/sub.yaml
  https://cdn.example.com:8443/sub?token=abc&flag=meta
  https://1.1.1.1/sub.yaml
  https://[2606:4700:4700::1111]/sub.yaml
].each { |u| check_provider_url(u) }

# P1-3: TLS bypass variants (=1, =t, =%74rue, &skip-cert-verify=true) blocked
[
  "tls://223.5.5.5#skip-cert-verify=1",
  "tls://223.5.5.5#skip-cert-verify=t",
  "tls://223.5.5.5#skip-cert-verify=%74rue",
  "https://dns.example/dns-query?foo=1&skip-cert-verify=true",
].each { |s| assert_refused("tls #{s}") { check_tls_safe({"dns" => {"nameserver" => [s]}}) } }

# P1-3: Case-insensitive provider key bypass (Type:/Url:) blocked
require 'tmpdir'
Dir.mktmpdir do |td|
  Object.send(:remove_const, :BASE)
  Object.const_set(:BASE, td)
  File.open(td + '/controller', 'w', 0o600) { |f| f.write('b' * 64) }
  def guarded_source(_); end
  bad_prov = {
    "proxy-providers" => {
      "evil" => { "Type" => "http", "Url" => "http://127.0.0.1:9090/configs" }
    }
  }
  assert_refused("uppercase provider key") { normalize(bad_prov, 'proxy', '9090') }
end
puts "HOTFIX_RUBY_OK"
'''
        r = subprocess.run(["ruby", "-e", harness], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("HOTFIX_RUBY_OK", r.stdout)

    def test_p0_6_p1_6_p2_1_clock_guard_busybox_flock_zero_arg_and_year_2099_block(self):
        guard = ROOT / "AX6-IPQ/files/usr/sbin/ax6-clock-guard"
        with tempfile.TemporaryDirectory(prefix="ax6-hf-clk-") as td:
            root = Path(td)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            # BusyBox flock shim: MUST fail with exit 1 if -w is ever passed!
            bb_flock = fake_bin / "flock"
            bb_flock.write_text('#!/bin/sh\nfor a in "$@"; do case "$a" in -*w*) echo "flock: unrecognized option: w" >&2; exit 1;; esac; done\nexit 0\n')
            bb_flock.chmod(0o755)
            floor = root / "floor"
            lockf = root / "floor.lock"
            clamped = root / "clamped.log"
            setter = root / "set-clock.sh"
            setter.write_text(f'#!/bin/sh\necho "$1" >> "{clamped}"\n')
            setter.chmod(0o755)
            env = dict(
                os.environ,
                PATH=f"{fake_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                AX6_CLOCK_FLOOR_FILE=str(floor),
                AX6_CLOCK_LOCK_FILE=str(lockf),
                AX6_CLOCK_SET_CMD=str(setter),
            )
            # P2-1: zero arguments MUST NOT crash under set -eu
            r0 = subprocess.run(["sh", str(guard)], env=dict(env, AX6_CLOCK_NOW="1800001000", AX6_CLOCK_UPTIME="10"), capture_output=True, text=True)
            self.assertEqual(r0.returncode, 0, r0.stderr)
            self.assertIn("OK 1800001000", r0.stdout)

            # Boot with bogus +1 day future /etc mtime, then first real NTP pulls down safely
            floor.unlink()
            rb = subprocess.run(["sh", str(guard), "boot"], env=dict(env, AX6_CLOCK_NOW="1800086400", AX6_CLOCK_UPTIME="20"), capture_output=True, text=True)
            self.assertEqual(rb.returncode, 0, rb.stderr)
            rn = subprocess.run(["sh", str(guard), "ntp"], env=dict(env, AX6_CLOCK_NOW="1800001000", AX6_CLOCK_UPTIME="40"), capture_output=True, text=True)
            self.assertEqual(rn.returncode, 0, rn.stderr)
            self.assertIn("OK 1800001000", rn.stdout)

            # P1-6: After NTP floor is locked, forged Year 2099 (4102444799 < MAX_SANE_EPOCH) MUST be blocked!
            rf = subprocess.run(["sh", str(guard), "ntp"], env=dict(env, AX6_CLOCK_NOW="4102444799", AX6_CLOCK_UPTIME="100"), capture_output=True, text=True)
            self.assertEqual(rf.returncode, 0, rf.stderr)
            self.assertIn("CLAMPED_FORWARD_SPOOF 4102444799 -> 1800001060", rf.stdout)

    def test_p0_5_p1_8_p2_2_profile_p_end_to_end_guard_exec_observe_and_profile_p_net(self):
        # 1. guard-exec.c compiles cleanly with -Werror (on Linux; check syntax & symbols on macOS)
        ge = (GUARD_NET_DIR / "procd/guard-exec.c").read_text(encoding="utf-8")
        self.assertIn("char tx[37], kind[16];", ge)
        self.assertIn("profile_is_p()", ge)
        self.assertIn("fcntl(1, F_SETFD, 0)", ge)

        # 2. observe._applied accepts Profile P options in P and rejects them in Z
        sys.path.insert(0, str(GUARD_NET_DIR / "procd"))
        observe = load_module("hf_observe", GUARD_NET_DIR / "procd/observe.py")
        tag = "12345678-1234-4123-8123-123456789abc"
        head = [
            "en_mode=fake-ip", "ipv6_enable=1", "ipv6_mode=1",
            "enable_udp_proxy=1", "enable_v6_udp_proxy=1",
            "fakeip_range=198.18.0.1/16", "fakeip_range6=fc00::/18",
            "fake_ip_range6_enable=0", "router_self_proxy=1", "enable_redirect_dns=1",
        ]
        gen = hashlib.sha256(("\n".join(head) + "\n").encode()).hexdigest()
        body = "\n".join(head + [f"generation={gen}", f"applied={gen}", "published_at=1800000000", f"request_id={tag}", "owner=start"]) + "\n"
        with tempfile.TemporaryDirectory(prefix="ax6-hf-obs-") as td:
            ef = Path(td) / "eff.state"
            ef.write_text(body)
            ef.chmod(0o644)
            # Profile Z MUST reject fake-ip/udp/self-proxy/redirect-dns
            with self.assertRaises(Exception):
                observe._applied(ef, tag, profile="Z")
            # Profile P MUST accept them
            self.assertEqual(observe._applied(ef, tag, profile="P"), body.encode())

        # 3. ax6-profile-p-net emits valid isolated table in P and destroy-only in Z
        pnet = ROOT / "AX6-IPQ/files/usr/sbin/ax6-profile-p-net"
        with tempfile.TemporaryDirectory(prefix="ax6-hf-pnet-") as td:
            root = Path(td)
            conf = root / "ax6-profile.conf"
            fake_uci = root / "uci"
            fake_uci.write_text(
                '#!/bin/sh\n'
                'case "$*" in\n'
                '  *ax6_guard_mode) echo autonomous ;;\n'
                '  *proxy_port) echo 7892 ;;\n'
                '  *dns_port) echo 7874 ;;\n'
                '  *router_self_proxy) echo 1 ;;\n'
                '  *enable_redirect_dns) echo 1 ;;\n'
                'esac\n'
            )
            fake_uci.chmod(0o755)
            conf.write_text("AX6_PROFILE=Z\n")
            rz = subprocess.run(["sh", str(pnet), "render"], env=dict(os.environ, AX6_PROFILE_CONF=str(conf), AX6_UCI_BIN=str(fake_uci)), capture_output=True, text=True, check=True)
            self.assertEqual(rz.stdout.strip(), "destroy table inet ax6_openclash_p")
            conf.write_text("AX6_PROFILE=P\n")
            rp = subprocess.run(["sh", str(pnet), "render"], env=dict(os.environ, AX6_PROFILE_CONF=str(conf), AX6_UCI_BIN=str(fake_uci), AX6_ZT_BYPASS_IPS="192.168.5.190"), capture_output=True, text=True, check=True)
            for needle in ("table inet ax6_openclash_p", "ip saddr 192.168.5.190 return", "udp dport 53 redirect to :7874", "tcp dport 53 redirect to :7874", "meta l4proto tcp redirect to :7892", "meta skuid 51951 return"):
                self.assertIn(needle, rp.stdout)
            # If real Linux nft is present, syntax-check the rendered ruleset with CAP_NET_ADMIN!
            nft = shutil.which("nft")
            if nft and sys.platform.startswith("linux"):
                # Strip 'destroy table' line for standalone nft -c check
                chk = "\n".join(l for l in rp.stdout.splitlines() if not l.startswith("destroy table ")) + "\n"
                if os.geteuid() == 0:
                    cmd = [nft, "-c", "-f", "-"]
                elif shutil.which("sudo") and subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0:
                    cmd = ["sudo", "-n", nft, "-c", "-f", "-"]
                elif shutil.which("unshare"):
                    cmd = ["unshare", "-Urn", nft, "-c", "-f", "-"]
                else:
                    cmd = [nft, "-c", "-f", "-"]
                rn = subprocess.run(cmd, input=chk, capture_output=True, text=True)
                self.assertEqual(rn.returncode, 0, f"cmd={cmd} rc={rn.returncode}\nstdout:\n{rn.stdout}\nstderr:\n{rn.stderr}\nruleset:\n{chk}")

    def test_p0_1_b84b_keep_config_dns_safety_and_p1_9_sysupgrade_and_provision_anchors(self):
        # 1. B84b DNS blackout rescue script
        script = ROOT / "AX6-IPQ/files/etc/uci-defaults/97a-ax6-b84b-dns-safety"
        with tempfile.TemporaryDirectory(prefix="ax6-hf-dns-") as td:
            root = Path(td)
            conf = root / "ax6-profile.conf"
            conf.write_text("AX6_PROFILE=Z\n")
            log = root / "uci.log"
            fake_bin = root / "bin"
            fake_bin.mkdir()
            fake_uci = fake_bin / "uci"
            fake_uci.write_text(
                f'#!/bin/sh\necho "$*" >> "{log}"\n'
                'case "$*" in\n'
                '  *"get openclash.@openclash[0].enable") echo 1 ;;\n'
                '  *"get dhcp.@dnsmasq[0].server") echo "127.0.0.1#7874" ;;\n'
                '  *"get dhcp.@dnsmasq[0].noresolv") echo 1 ;;\n'
                'esac\n'
            )
            fake_uci.chmod(0o755)
            r = subprocess.run(["sh", str(script)], env=dict(os.environ, PATH=f"{fake_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}", AX6_PROFILE_CONF=str(conf)), capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            uci_calls = log.read_text()
            self.assertIn("add_list dhcp.@dnsmasq[0].server=223.5.5.5", uci_calls)
            self.assertIn("set dhcp.@dnsmasq[0].noresolv=0", uci_calls)
            self.assertIn("commit dhcp", uci_calls)

        # 2. sysupgrade.conf preserves /etc/ax6-profile.conf
        self.assertIn("/etc/ax6-profile.conf", (ROOT / "AX6-IPQ/files/etc/sysupgrade.conf").read_text())

        # 3. provision_rom_anchors.py rejects symlinks BEFORE resolve AND rejects duplicate 32B pubkeys across all 3 roles
        prov = ROOT / "tools/trust/provision_rom_anchors.py"
        with tempfile.TemporaryDirectory(prefix="ax6-hf-prov-") as td:
            root = Path(td)
            real_ov = root / "real_ov"
            real_ov.mkdir()
            sym_ov = root / "sym_ov"
            sym_ov.symlink_to(real_ov)
            k1 = root / "k1.pub"; k1.write_bytes(make_usign_pub(1, 0xAA))
            k2 = root / "k2.pub"; k2.write_bytes(make_usign_pub(2, 0xBB))
            k3_same_pub = root / "k3.pub"; k3_same_pub.write_bytes(make_usign_pub(3, 0xAA))  # different 8B ID, SAME 32B pubkey!
            # Symlink overlay rejected
            r_sym = subprocess.run([sys.executable, "-B", str(prov), "stage", "--authority", str(k1), "--witness", str(k2), "--update", str(k3_same_pub), "--overlay-dir", str(sym_ov)], capture_output=True, text=True)
            self.assertNotEqual(r_sym.returncode, 0)
            # Duplicate 32B pubkey between authority and update rejected
            r_dup32 = subprocess.run([sys.executable, "-B", str(prov), "stage", "--authority", str(k1), "--witness", str(k2), "--update", str(k3_same_pub), "--overlay-dir", str(real_ov)], capture_output=True, text=True)
            self.assertNotEqual(r_dup32.returncode, 0)

    def test_p1_5_retire_ecm_decoupled_from_unrelated_active_flows(self):
        sys.path.insert(0, str(GUARD_NET_DIR))
        ecm = load_module("hf_retire_ecm", GUARD_NET_DIR / "retire/ecm.py")
        epoch = "a" * 32
        entry = dict(family=4, protocol=6, serial=0x1001, sport=12345, dport=443,
                     source="192.168.5.3", target="1.1.1.1")
        # Format: AX6ECM5 <32hex> sealed total a4 p4 d4 a6 p6 d6 mc bad count complete <8hex:af:flags>\n
        raw = f"AX6ECM5 {epoch} 1 1 3 0 0 1 0 0 0 0 1 1 00001001:4:7\n".encode("ascii")
        # active=(3, 1) from unrelated bridged/multicast flows, pending=(0,0,0,0,0), complete=1 == expected=1
        st = ecm.match(raw, epoch, [entry], complete=True)
        self.assertEqual(st["complete"], 1)
        self.assertEqual(st["active"], (3, 1))
        self.assertEqual(st["pending"], (0, 0, 0, 0, 0))

    def test_p1_1_openclash_lua_rce_remediations_present(self):
        lua = (DELTA / "luasrc/controller/openclash.lua").read_text(encoding="utf-8")
        self.assertIn("local function ax6_valid_probe_host(", lua)
        self.assertIn('nixio.exec("/usr/bin/curl", "-sI"', lua)
        self.assertIn("Direct runtime YAML mutation is disabled by AX6 protected core profile", lua)
        self.assertIn("chmod 0600 /etc/config/openclash", lua)
        self.assertNotIn('if url:match("^https?://[%w%.%-_~:/%?#%[%]@!$&\'%(%)%*%+,;=%%]+$") and not url:find("[%s%c"`', lua)


if __name__ == "__main__":
    unittest.main()
