#!/usr/bin/env python3
"""Strict zero-skip verification for R16-E (Wave 2A):
- Explicit Profile P (home autonomous) vs Profile Z (dual-signed zero-trust) split
- RT-GE-01 monotonic wall-clock floor guard & NTP hardening
- RT-RB-01/05 YAML typed/case-folded dupes, external-doh-server, SIGKILL recovery, Mode P DoH
- RT-GN Mode Z multi-egress E records, lo :7874 resolver rule, bridge l2_isolated, lease ZT/DHCP/NTP
- ROM deterministic inventory anchor (Package/ax6-guard-net/postinst) & trust anchor provisioner
- Upstream firewall4 ICMPv6 unsolicited-error & ping-flood drops
"""
import base64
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
DELTA = ROOT / "AX6-IPQ/openclash-v2/delta"


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def make_fake_usign_pub(seed_byte: int) -> bytes:
    raw = b"Ed" + bytes([seed_byte]) * 8 + bytes([(seed_byte + 1) & 0xFF]) * 32
    assert len(raw) == 42
    b64 = base64.b64encode(raw)
    return b"untrusted comment: test key\n" + b64 + b"\n"


class TestAx6R16Wave2aProfileResiduals(unittest.TestCase):
    def test_r16e_profile_ctl_and_openclash_profile_pz_split(self):
        ctl = ROOT / "AX6-IPQ/files/usr/sbin/ax6-profile-ctl"
        conf_default = (ROOT / "AX6-IPQ/files/etc/ax6-profile.conf").read_text(encoding="utf-8")
        self.assertIn("AX6_PROFILE=Z", conf_default)

        with tempfile.TemporaryDirectory(prefix="ax6-r16e-prof-") as td:
            root = Path(td)
            conf = root / "ax6-profile.conf"
            rom = root / "rom"
            rom.mkdir()
            env = dict(
                os.environ,
                AX6_PROFILE_CONF=str(conf),
                AX6_ROM_DIR=str(rom),
                AX6_CLOCK_NOW="1800000000",
            )
            # Missing config defaults fail-closed to Z
            r_get = subprocess.run(["sh", str(ctl), "get"], env=env, capture_output=True, text=True)
            self.assertEqual(r_get.returncode, 0, r_get.stderr)
            self.assertEqual(r_get.stdout.strip(), "Z")

            # Unprovisioned Profile Z audit MUST fail closed with exit 2
            r_aud_z = subprocess.run(["sh", str(ctl), "audit"], env=env, capture_output=True, text=True)
            self.assertEqual(r_aud_z.returncode, 2, r_aud_z.stdout + r_aud_z.stderr)
            self.assertIn("trust_state=UNSIGNED_CI_BUILD", r_aud_z.stdout)

            # Switch to Profile P -> audit returns 0 with valid clock
            r_set_p = subprocess.run(["sh", str(ctl), "set", "P"], env=env, capture_output=True, text=True)
            self.assertEqual(r_set_p.returncode, 0, r_set_p.stderr)
            self.assertEqual(conf.read_text().splitlines()[-1], "AX6_PROFILE=P")
            r_aud_p = subprocess.run(["sh", str(ctl), "audit"], env=env, capture_output=True, text=True)
            self.assertEqual(r_aud_p.returncode, 0, r_aud_p.stdout + r_aud_p.stderr)
            self.assertIn("mode_description=home-autonomous", r_aud_p.stdout)

            # Clock below CORE_BUILD_EPOCH fails audit with exit 3 even in Profile P
            r_bad_clk = subprocess.run(
                ["sh", str(ctl), "audit"],
                env=dict(env, AX6_CLOCK_NOW="1700000000"),
                capture_output=True, text=True,
            )
            self.assertEqual(r_bad_clk.returncode, 3)

            # Invalid profile rejected with exit 64
            r_bad_set = subprocess.run(["sh", str(ctl), "set", "X"], env=env, capture_output=True, text=True)
            self.assertEqual(r_bad_set.returncode, 64)

            # Provisioned Profile Z passes audit with exit 0
            for fn in ("ax6-guard-authority.pub", "ax6-guard-witness.pub", "ax6-openclash-update.pub"):
                (rom / fn).write_bytes(make_fake_usign_pub(1))
            subprocess.run(["sh", str(ctl), "set", "Z"], env=env, check=True, capture_output=True)
            r_aud_z_ok = subprocess.run(["sh", str(ctl), "audit"], env=env, capture_output=True, text=True)
            self.assertEqual(r_aud_z_ok.returncode, 0, r_aud_z_ok.stdout)
            self.assertIn("trust_state=PROVISIONED", r_aud_z_ok.stdout)

        # Verify openclash init ax6_profile() accepts Profile P home settings while keeping Z strict
        init = (DELTA / "root/etc/init.d/openclash").read_text(encoding="utf-8")
        profile_fn, = re.findall(r'^ax6_profile\(\)\n\{\n.*?^\}', init, re.M | re.S)
        probe_p = profile_fn + r'''
AX6_PROFILE=P
small_flash_memory=0 smart_enable=0 en_mode=fake-ip enable_udp_proxy=1 enable_v6_udp_proxy=1
ipv6_mode=1 router_self_proxy=1 enable_redirect_dns=1 dns_port=7874 proxy_port=7892 http_port=7890
core_type=Meta AX6_GUARD_MODE=autonomous
ax6_profile
'''
        rp = subprocess.run(["sh", "-c", probe_p], capture_output=True, text=True)
        self.assertEqual(rp.returncode, 0, rp.stderr)
        # Profile P still rejects unsafe flags (tun, small_flash_memory, OIX_TOKEN)
        for bad in ("en_mode_tun=tun", "small_flash_memory=1", "OIX_TOKEN=x", "core_type=other"):
            rb = subprocess.run(["sh", "-c", probe_p.replace("ax6_profile\n", f"{bad}\nax6_profile\n")], capture_output=True)
            self.assertNotEqual(rb.returncode, 0, bad)

    def test_r16e_rt_ge_01_clock_guard_blocks_rollback_and_future_spoof(self):
        guard = ROOT / "AX6-IPQ/files/usr/sbin/ax6-clock-guard"
        cn = (ROOT / "AX6-IPQ/files/etc/uci-defaults/97-ax6-cn-defaults").read_text(encoding="utf-8")
        self.assertIn("uci -q set system.ntp.use_dhcp='0'", cn)
        self.assertTrue((ROOT / "AX6-IPQ/files/etc/init.d/ax6-clock-guard").is_file())
        self.assertTrue((ROOT / "AX6-IPQ/files/etc/hotplug.d/ntp/05-ax6-clock-floor").is_file())

        # guard-exec.c and oc_tx.py enforce upper bound while preserving verify-ax6-guard-v2 counts
        ge = (ROOT / "tools/guard-net/procd/guard-exec.c").read_text(encoding="utf-8")
        self.assertIn("#define CORE_BUILD_EPOCH 1791776654LL", ge)
        self.assertIn("#define CORE_MAX_SANE_EPOCH 4102444800LL", ge)
        self.assertEqual(ge.count("if (!core_clock_ok()) return 75;"), 2)
        tx = (ROOT / "tools/guard-net/oc_tx.py").read_text(encoding="utf-8")
        self.assertIn("CORE_BUILD_EPOCH = 1791776654", tx)
        self.assertIn("CORE_MAX_SANE_EPOCH = 4102444800", tx)
        self.assertEqual(tx.count("    require_clock()"), 8)

        with tempfile.TemporaryDirectory(prefix="ax6-r16e-clk-") as td:
            root = Path(td)
            floor = root / "floor"
            lockf = root / "floor.lock"
            clamped = root / "clamped.log"
            setter = root / "set-clock.sh"
            setter.write_text(f'#!/bin/sh\necho "$1" >> "{clamped}"\n')
            setter.chmod(0o755)
            base_env = dict(
                os.environ,
                AX6_CLOCK_FLOOR_FILE=str(floor),
                AX6_CLOCK_LOCK_FILE=str(lockf),
                AX6_CLOCK_SET_CMD=str(setter),
            )
            # 1. Boot with valid clock establishes floor
            r1 = subprocess.run(["sh", str(guard), "boot"], env=dict(base_env, AX6_CLOCK_NOW="1800001000", AX6_CLOCK_UPTIME="100"), capture_output=True, text=True)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertIn("OK 1800001000", r1.stdout)

            # 2. Small legitimate NTP backward slew (-120s) is accepted
            r2 = subprocess.run(["sh", str(guard), "ntp"], env=dict(base_env, AX6_CLOCK_NOW="1800000900", AX6_CLOCK_UPTIME="120"), capture_output=True, text=True)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertIn("OK 1800000900", r2.stdout)

            # 3. Unauthenticated NTP rollback below CORE_BUILD_EPOCH is clamped!
            r3 = subprocess.run(["sh", str(guard), "ntp"], env=dict(base_env, AX6_CLOCK_NOW="1700000000", AX6_CLOCK_UPTIME="220"), capture_output=True, text=True)
            self.assertEqual(r3.returncode, 0, r3.stderr)
            self.assertIn("CLAMPED_ROLLBACK 1700000000 -> 1800001000", r3.stdout)

            # 4. Rollback > 300s below monotonic floor (even if still > CORE_BUILD_EPOCH) is clamped!
            r4 = subprocess.run(["sh", str(guard), "ntp"], env=dict(base_env, AX6_CLOCK_NOW="1799990000", AX6_CLOCK_UPTIME="320"), capture_output=True, text=True)
            self.assertEqual(r4.returncode, 0, r4.stderr)
            self.assertIn("CLAMPED_ROLLBACK 1799990000 -> 1800001100", r4.stdout)

            # 5. Crazy future spoof (> 2100-01-01) is clamped!
            r5 = subprocess.run(["sh", str(guard), "ntp"], env=dict(base_env, AX6_CLOCK_NOW="4500000000", AX6_CLOCK_UPTIME="420"), capture_output=True, text=True)
            self.assertEqual(r5.returncode, 0, r5.stderr)
            self.assertIn("CLAMPED_FUTURE 4500000000 -> 1800001200", r5.stdout)
            self.assertEqual(clamped.read_text().splitlines(), ["1800001000", "1800001100", "1800001200"])

    def test_r16e_rt_rb_01_05_typed_dups_doh_strip_sigkill_and_profile_p(self):
        stage = DELTA / "root/usr/share/openclash/ax6-stage.rb"
        text = stage.read_text(encoding="utf-8")
        r = subprocess.run(["ruby", "-c", str(stage)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        # Verify SIGKILL recovery & external-doh-server & atomic controller key present
        for needle in (
            "external-doh-server",
            "typed duplicate yaml key",
            "case-folded duplicate yaml key",
            "url skip-cert-verify forbidden",
            "write_atomic_root(key,",
            "ks.size == 0",
            "path + '.ax6init'",
        ):
            self.assertIn(needle, text)

        defs = text.split("\nbegin\n", 1)[0]
        harness = defs + r'''
def assert_refused(label)
  begin
    yield
  rescue StandardError
    return
  end
  raise "EXPECTED REFUSAL: #{label}"
end

# RT-RB-01: typed duplicate keys MUST be rejected
assert_refused("bool true/True") { strict("true: 1\nTrue: 2\n") }
assert_refused("int hex/dec") { strict("0x10: a\n16: b\n") }
assert_refused("null tilde") { strict("~: a\nnull: b\n") }
assert_refused("case-folded") { strict("proxies:\n  - name: p\n    Skip-Cert-Verify: true\n    skip-cert-verify: false\n") }

# RT-RB-03/05: DNS URL fragment skip-cert-verify=true rejected
assert_refused("dns url skip-cert-verify") do
  check_tls_safe({"dns" => {"nameserver" => ["tls://223.5.5.5#skip-cert-verify=true"]}})
end

# RT-RB-01 + Profile Z vs Profile P normalize behavior (with temp controller key)
require 'tmpdir'
Dir.mktmpdir do |td|
  Object.send(:remove_const, :BASE)
  Object.const_set(:BASE, td)
  File.open(td + '/controller', 'w', 0o600) { |f| f.write('a' * 64) }
  # Note: guarded_source checks uid == 0; mock guarded_source & File.lstat mode for non-root host unittest
  def guarded_source(_); end

  sample = {
    "external-doh-server" => "/dns-query",
    "profile" => {"store-selected" => true, "store-fake-ip" => true},
    "dns" => {"enhanced-mode" => "fake-ip", "nameserver" => ["https://223.5.5.5/dns-query"]},
    "proxies" => [{"name" => "p1"}],
  }
  ENV['AX6_PROFILE'] = 'Z'
  z_out = normalize(Marshal.load(Marshal.dump(sample)), 'proxy', '9090')
  raise "Z kept external-doh-server" if z_out.key?('external-doh-server')
  raise "Z kept profile" if z_out.key?('profile')
  raise "Z did not enforce redir-host" unless z_out['dns']['enhanced-mode'] == 'redir-host'

  ENV['AX6_PROFILE'] = 'P'
  p_out = normalize(Marshal.load(Marshal.dump(sample)), 'autonomous', '9090')
  raise "P kept external-doh-server" if p_out.key?('external-doh-server')
  raise "P dropped fake-ip" unless p_out['dns']['enhanced-mode'] == 'fake-ip'
  raise "P dropped store-selected" unless p_out['profile'] == {'store-selected' => true, 'store-fake-ip' => true}
  raise "P missing port/redir-port" unless p_out['port'] == 7890 && p_out['redir-port'] == 7892
end
puts "R16E_RUBY_OK"
'''
        r2 = subprocess.run(["ruby", "-e", harness], capture_output=True, text=True)
        self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)
        self.assertIn("R16E_RUBY_OK", r2.stdout)

        # Verify openclash_custom_overwrite.rb strips arbitrary #skip-cert-verify=true from DNS arrays
        ov = ROOT / "AX6-IPQ/files/etc/openclash/custom/openclash_custom_overwrite.rb"
        with tempfile.TemporaryDirectory(prefix="ax6-r16e-ov-") as td:
            y = Path(td) / "sub.yaml"
            y.write_text(
                "dns:\n"
                "  nameserver:\n"
                "    - tls://custom.dns.example#skip-cert-verify=true\n"
                "    - tls://223.5.5.5#skip-cert-verify=true\n"
                "proxies:\n"
                "  - name: p1\n"
                "    type: ss\n"
                "    server: 1.2.3.4\n"
                "    port: 443\n"
            )
            ro = subprocess.run(["ruby", str(ov), str(y)], capture_output=True, text=True)
            self.assertEqual(ro.returncode, 0, ro.stderr)
            out = y.read_text()
            self.assertNotIn("skip-cert-verify=true", out.lower())
            self.assertIn("https://223.5.5.5/dns-query", out)

    def test_r16e_rt_gn_multi_egress_lo_7874_l2_isolation_and_lease_close(self):
        src = ROOT / "AX6-IPQ/ax6-guard-net/src/guard-net.c"
        cc = shutil.which("gcc") or shutil.which("cc") or shutil.which("clang")
        self.assertIsNotNone(cc)
        with tempfile.TemporaryDirectory(prefix="ax6-r16e-gn-") as td:
            bin_path = Path(td) / "guard-net"
            comp = subprocess.run(
                [cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", str(src), "-o", str(bin_path)],
                capture_output=True, text=True,
            )
            self.assertEqual(comp.returncode, 0, comp.stderr)
            plan = "\n".join([
                "AX6NET1 3 up proxy wan.100 192.0.2.130 2001:db8:8::2",
                "D admin1 admin active br-lan.10 02:11:22:33:44:01 192.168.5.2 fd00:10::2",
                "D work1 work active br-lan.20 02:11:22:33:44:02 192.168.5.3 fd00:10::3",
                "D iot1 iot active br-lan.30 02:11:22:33:44:03 192.168.5.4 fd00:10::4",
                "D guest1 guest active br-lan.40 02:11:22:33:44:04 192.168.5.5 fd00:10::5",
                "E 4 proxy tcp 198.51.100.10 8443",
                "E 4 proxy udp 198.51.100.11 443",
                "E 6 dns tcp 2001:db8:9::53 443",
            ]) + "\n"
            r = subprocess.run([str(bin_path), "compile"], input=plan, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            out = r.stdout
            for needle in (
                # Multi-egress E rules
                'oifname "wan.100" ip daddr 198.51.100.10 meta skuid 51951 ct direction original tcp dport 8443 accept',
                'iifname "wan.100" ip saddr 198.51.100.10 ct direction reply ct state established tcp sport 8443 accept',
                'oifname "wan.100" ip daddr 198.51.100.11 meta skuid 51951 ct direction original udp dport 443 accept',
                'oifname "wan.100" ip6 daddr 2001:db8:9::53 meta skuid 51952 ct direction original tcp dport 443 accept',
                # Loopback :7874 fix for ax6-guard-resolver (UID 51952 only)
                'oifname "lo" ip daddr 127.0.0.1 meta skuid 51952 meta l4proto { tcp, udp } th dport 7874 ct direction original accept',
                'oifname "lo" ip6 daddr ::1 meta skuid 51952 meta l4proto { tcp, udp } th dport 7874 ct direction original accept',
                # Bridge L2 lateral isolation for active IOT & GUEST MACs
                "set l2_isolated { type ether_addr; elements = { 02:11:22:33:44:03, 02:11:22:33:44:04 }; }",
                "ether saddr @l2_isolated counter name peers drop",
                "ether daddr @l2_isolated counter name peers drop",
            ):
                self.assertIn(needle, out, needle)
            # Duplicate E record rejected
            dup_plan = plan + "E 4 proxy tcp 198.51.100.10 8443\n"
            r_dup = subprocess.run([str(bin_path), "check"], input=dup_plan, capture_output=True, text=True)
            self.assertEqual(r_dup.returncode, 65)
            # Invalid port rejected
            bad_port = plan + "E 4 proxy tcp 198.51.100.12 0\n"
            r_bp = subprocess.run([str(bin_path), "check"], input=bad_port, capture_output=True, text=True)
            self.assertEqual(r_bp.returncode, 65)

        # lease.py closed_table accepts VLAN WAN & preserves DHCP/NTP/ZeroTier 9993
        lease = load_module("ax6_r16e_lease", ROOT / "tools/guard-net/lease.py")
        tbl = lease.closed_table("wan.100").decode("ascii")
        for needle in (
            'iifname "wan.100" udp sport 67 udp dport 68 return',
            'iifname "wan.100" udp sport 547 udp dport 546 return',
            'iifname "wan.100" udp sport 123 ct direction reply ct state established return',
            'oifname "wan.100" meta skuid 123 udp dport 123 ct direction original return',
            'iifname "wan.100" udp sport 9993 udp dport 9993 return',
            'oifname "wan.100" meta skuid 0 udp sport 9993 udp dport 9993 return',
        ):
            self.assertIn(needle, tbl, needle)
        for bad_wan in ("lo", "wan..1", "wan.", "../wan"):
            with self.assertRaises(ValueError):
                lease.closed_table(bad_wan)

    def test_r16e_rom_inventory_postinst_and_trust_provisioner(self):
        mk = (ROOT / "AX6-IPQ/ax6-guard-net/Makefile").read_text(encoding="utf-8")
        self.assertIn("define Package/ax6-guard-net/postinst", mk)
        self.assertIn("/etc/ax6-openclash-inventory.sha256", mk)
        self.assertIn("luci-app-openclash.list", mk)

        prov = ROOT / "tools/trust/provision_rom_anchors.py"
        with tempfile.TemporaryDirectory(prefix="ax6-r16e-prov-") as td:
            root = Path(td)
            keys = root / "keys"
            keys.mkdir()
            overlay = root / "overlay"
            overlay.mkdir()
            (keys / "auth.pub").write_bytes(make_fake_usign_pub(1))
            (keys / "wit.pub").write_bytes(make_fake_usign_pub(2))
            (keys / "upd.pub").write_bytes(make_fake_usign_pub(3))
            (keys / "approved.sha256").write_text("a" * 64 + "\n")

            # Valid independent keys succeed
            r_ok = subprocess.run(
                [sys.executable, "-B", str(prov), "stage",
                 "--authority", str(keys / "auth.pub"),
                 "--witness", str(keys / "wit.pub"),
                 "--update", str(keys / "upd.pub"),
                 "--approved-v2", str(keys / "approved.sha256"),
                 "--overlay-dir", str(overlay)],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            res = json.loads(r_ok.stdout)
            self.assertEqual(res["status"], "PROVISIONED")
            self.assertNotEqual(res["authority_fp"], res["witness_fp"])

            r_ver = subprocess.run(
                [sys.executable, "-B", str(prov), "verify", "--overlay-dir", str(overlay)],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ver.returncode, 0, r_ver.stderr)
            self.assertEqual(json.loads(r_ver.stdout)["status"], "VERIFIED")

            # Identical authority == witness MUST fail closed
            r_same = subprocess.run(
                [sys.executable, "-B", str(prov), "stage",
                 "--authority", str(keys / "auth.pub"),
                 "--witness", str(keys / "auth.pub"),
                 "--update", str(keys / "upd.pub"),
                 "--overlay-dir", str(root / "overlay2")],
                capture_output=True, text=True,
            )
            self.assertNotEqual(r_same.returncode, 0)

    def test_r16e_workflow_guards_and_manifest_sync(self):
        manifest = json.loads((ROOT / "AX6-IPQ/openclash-v2/manifest.json").read_text(encoding="utf-8"))
        import hashlib
        for rel in ("root/etc/init.d/openclash", "root/usr/share/openclash/ax6-stage.rb"):
            actual = hashlib.sha256((DELTA / rel).read_bytes()).hexdigest()
            self.assertEqual(manifest[rel][1], actual, f"manifest.json stale for {rel}")
        wf = (ROOT / ".github/workflows/build-AX6-NSS.yml").read_text(encoding="utf-8")
        for needle in (
            "Drop-ICMPv6-Ping-Input",
            "Drop-ICMPv6-Ping-Forward",
            "etc/ax6-openclash-inventory.sha256",
            "etc/ax6-profile.conf",
            "usr/sbin/ax6-clock-guard",
        ):
            self.assertIn(needle, wf, needle)


if __name__ == "__main__":
    unittest.main()
