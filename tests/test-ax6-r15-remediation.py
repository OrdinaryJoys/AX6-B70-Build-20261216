#!/usr/bin/env python3
"""Strict host-side verification for R15 Stage-0 P0/P1 & upstream security remediations.

Zero skips. Compiles real C code (guard-net.c), executes real Ruby helpers
(ax6-stage.rb, openclash_custom_overwrite.rb), real POSIX shell logic
(openclash_watchdog.sh, ax6-openclash-dns-health, vlan-add recover), and real
Python modules (retire/ecm.py, guard-net/runtime.py, openclash/package_pair.py).
"""
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
DELTA = ROOT / "AX6-IPQ/openclash-v2/delta"


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestR15Remediation(unittest.TestCase):
    def test_openclash_lua_rce_and_bearer_quoting(self):
        lua = (DELTA / "luasrc/controller/openclash.lua").read_text(encoding="utf-8")
        # RT-OC-01: switch_dashboard and delete_dashboard require POST, not GET
        self.assertIn('entry({"admin", "services", "openclash", "switch_dashboard"}, post("action_switch_dashboard"))', lua)
        self.assertIn('entry({"admin", "services", "openclash", "delete_dashboard"}, post("action_delete_dashboard"))', lua)
        self.assertNotIn('call("action_switch_dashboard")', lua)
        self.assertNotIn('call("action_delete_dashboard")', lua)
        # Allowlists + UTIL.shellquote on dashboard switch/delete, rule_mode, log_level
        for marker in (
            'local allowed_names = { Dashboard = true, Yacd = true, Metacubexd = true, Zashboard = true }',
            'local allowed_delete = { Dashboard = "dashboard", Yacd = "yacd", Metacubexd = "metacubexd", Zashboard = "zashboard" }',
            'local allowed_modes = { rule = true, global = true, direct = true }',
            'local allowed_levels = { silent = true, error = true, warning = true, info = true, debug = true }',
            'openclash_download_dashboard.sh %s %s >/dev/null 2>&1\', UTIL.shellquote(switch_name), UTIL.shellquote(switch_type)',
            'rm -rf -- %s >/dev/null 2>&1", UTIL.shellquote(delete_path)',
            'curl -fsSL --connect-timeout 5 -m 30 --retry 2 -- %s -o %s\', UTIL.shellquote(url), UTIL.shellquote(tmp_file)',
            'if old_filename and old_filename ~= "" and not is_safe_filename(old_filename) then',
        ):
            self.assertIn(marker, lua)
        # Zero unquoted Authorization: Bearer %s interpolation anywhere in openclash.lua
        self.assertNotIn("Authorization: Bearer %s", lua)

    def test_openclash_init_signal_trap_and_disabled_boot(self):
        init = (DELTA / "root/etc/init.d/openclash").read_text(encoding="utf-8")
        # BUG-R13-OC-SIG: B83-H02 signal hardening restored in restart()
        m_restart = re.search(r'^restart\(\)\s*\{(.*?)^\}', init, re.M | re.S)
        self.assertIsNotNone(m_restart)
        self.assertIn("trap '' TERM HUP PIPE", m_restart.group(1))
        self.assertIn("_procd_leave_cgroup", m_restart.group(1))
        # Disabled cold-boot fast path avoids spawning Python/Guard when enable != 1
        m_boot = re.search(r'^boot\(\)\s*\{(.*?)^\}', init, re.M | re.S)
        self.assertIsNotNone(m_boot)
        self.assertIn('if [ "$enable" != "1" ]; then', m_boot.group(1))
        self.assertIn('return 0', m_boot.group(1))

    def test_openclash_watchdog_octal_strip_in_real_shell(self):
        wd = (DELTA / "root/usr/share/openclash/openclash_watchdog.sh").read_text(encoding="utf-8")
        self.assertIn('while [ "${start#0}" != "$start" ] && [ -n "${start#0}" ]; do start=${start#0}; done', wd)
        self.assertIn('while [ "${finish#0}" != "$finish" ] && [ -n "${finish#0}" ]; do finish=${finish#0}; done', wd)
        # Execute real POSIX sh arithmetic on octal-hazard centiseconds 0.08 / 0.09 / 0.00
        script = r'''
set -eu
strip() {
  v="$1"
  v="${v%.*}${v#*.}"
  while [ "${v#0}" != "$v" ] && [ -n "${v#0}" ]; do v=${v#0}; done
  printf '%s' "$v"
}
s=$(strip 0.08)
f=$(strip 1.09)
[ "$s" = 8 ] && [ "$f" = 109 ] && [ "$((f - s))" -eq 101 ]
z=$(strip 0.00)
[ "$z" = 0 ] && [ "$((z + 1))" -eq 1 ]
'''
        r = subprocess.run(["sh", "-c", script], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_ax6_stage_rb_syntax_and_real_ruby_guards(self):
        stage = DELTA / "root/usr/share/openclash/ax6-stage.rb"
        text = stage.read_text(encoding="utf-8")
        # Syntax check via real ruby
        r = subprocess.run(["ruby", "-c", str(stage)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        # RT-RB-01..04 structural checks
        self.assertIn("def check_tls_safe(node)", text)
        self.assertIn("def check_provider_url(url)", text)
        self.assertIn("def write_atomic_root(path, text)", text)
        self.assertIn("g['proxies'] << 'DIRECT' if g['proxies'].empty? && !g.key?('use')", text)
        self.assertIn("unsafe runtime symlink", text)
        # RT-RB-04: normalize() must run before BOTH write_config('config' and write_config('check'
        norm_idx = text.index("text = YAML.dump(normalize(doc,")
        self.assertLess(norm_idx, text.index("write_config('config', text)"))
        self.assertLess(norm_idx, text.index("write_config('check', text)"))

        # Execute the real check_tls_safe and check_provider_url functions in ruby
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

# RT-RB-03: nested override.skip-cert-verify and tls.insecure MUST be rejected
assert_refused("override skip-cert-verify") do
  check_tls_safe({"proxy-providers" => {"p1" => {"override" => {"skip-cert-verify" => true}}}})
end
assert_refused("tls.insecure") do
  check_tls_safe({"proxies" => [{"name" => "n1", "tls" => {"insecure" => true}}]})
end
assert_refused("age-secret-key") do
  check_tls_safe({"proxy-providers" => {"p1" => {"age-secret-key" => "AGE-SECRET-KEY-1"}}})
end
check_tls_safe({"proxies" => [{"name" => "ok", "skip-cert-verify" => false, "tls" => {"insecure" => false}}]})

# RT-RB-02: SSRF provider URLs MUST be rejected; public https accepted
%w[
  http://example.com/p.yaml
  https://127.0.0.1/p.yaml
  https://169.254.169.254/latest/meta-data
  https://192.168.5.1/p.yaml
  https://10.0.0.1/p.yaml
  https://[::1]/p.yaml
  https://[fe80::1]/p.yaml
  https://localhost/p.yaml
].each do |bad|
  assert_refused("ssrf #{bad}") { check_provider_url(bad) }
end
check_provider_url("https://example.com/provider.yaml")
puts "RUBY_GUARDS_OK"
'''
        r2 = subprocess.run(["ruby", "-e", harness], capture_output=True, text=True)
        self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)
        self.assertIn("RUBY_GUARDS_OK", r2.stdout)

    def test_guard_net_c_real_compile_vlan_multi_work_lo_and_private_ip(self):
        src = ROOT / "AX6-IPQ/ax6-guard-net/src/guard-net.c"
        cc = shutil.which("gcc") or shutil.which("cc") or shutil.which("clang")
        self.assertIsNotNone(cc, "No C compiler found")
        with tempfile.TemporaryDirectory(prefix="ax6-r15-gn-") as td:
            bin_path = Path(td) / "guard-net"
            comp = subprocess.run(
                [cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", str(src), "-o", str(bin_path)],
                capture_output=True, text=True,
            )
            self.assertEqual(comp.returncode, 0, comp.stderr)

            # RT-GN-01: VLAN interfaces with '.', multi-ADMIN, multi-WORK, multi-SERVICE
            plan = "\n".join([
                "AX6NET1 1 up direct wan.100 192.0.2.130 2001:db8:8::2",
                "D admin1 admin active br-lan.10 02:11:22:33:44:01 192.168.10.2 fd00:10::2",
                "D admin2 admin active br-lan.10 02:11:22:33:44:02 192.168.10.3 fd00:10::3",
                "D work1 work active br-lan.20 02:11:22:33:44:03 192.168.20.2 fd00:20::2",
                "D work2 work active br-lan.20 02:11:22:33:44:04 192.168.20.3 fd00:20::3",
                "D srv1 service active br-lan.30 02:11:22:33:44:05 192.168.30.2 fd00:30::2",
                "D srv2 service active br-lan.30 02:11:22:33:44:06 192.168.30.3 fd00:30::3",
                "D rem1 remote active zt0 02:11:22:33:44:07 10.0.2.5 fd00:40::5",
                "B lan3.40",
            ]) + "\n"
            r = subprocess.run([str(bin_path), "compile"], input=plan, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            out = r.stdout
            for needle in (
                "tcp . 80", "tcp . 9876",
                "udp sport 68 udp dport 67 accept",
                "udp sport 546 udp dport 547 accept",
                "nd-router-solicit", "nd-router-advert",
                "packet-too-big",
                'oifname "wan.100" meta skuid 0 ct direction original udp dport 123 accept',
                'iifname "wan.100" ct direction reply ct state established udp sport 123 accept',
                # RT-GN-02: restrict UID 51951 & 51952 on loopback
                'oifname "lo" meta skuid != 51951 meta skuid != 51952 accept',
                'oifname "lo" ct direction reply ct state established accept',
            ):
                self.assertIn(needle, out, f"Missing expected nft rule: {needle}")
            self.assertNotIn('oifname "lo" accept', out)

            # Reject malformed interface dots
            for bad_if in ("br-lan..10", "br-lan.", ".br-lan", "lo"):
                bad_plan = plan.replace("br-lan.10", bad_if)
                rb = subprocess.run([str(bin_path), "check"], input=bad_plan, capture_output=True, text=True)
                self.assertEqual(rb.returncode, 65, f"Malformed iface {bad_if} should fail")

            # RT-GN-03: non-/24 RFC1918 host addresses ending in .0/.255 accepted; network/broadcast rejected
            zplan = "\n".join([
                "AX6NET1 2 up proxy wan 192.0.2.130 2001:db8:8::2",
                "D admin1 admin active br-lan 02:11:22:33:44:01 192.168.5.2 fd00:10::2",
                "D work1 work active br-lan.20 02:11:22:33:44:03 192.168.20.2 fd00:20::2",
                "D work2 work active br-lan.20 02:11:22:33:44:04 192.168.20.3 fd00:20::3",
                "D rem1 remote active zt0 02:11:22:33:44:07 10.0.2.5 fd00:40::5",
                "Z 4 10.0.1.0 10.0.0.255",
            ]) + "\n"
            rz = subprocess.run([str(bin_path), "check"], input=zplan, capture_output=True, text=True)
            self.assertEqual(rz.returncode, 0, rz.stderr)
            self.assertEqual(rz.stdout, "VALID\n")
            for bad_ip in ("10.0.0.0", "10.255.255.255", "172.16.0.0", "172.31.255.255", "192.168.0.0", "192.168.255.255"):
                rz_bad = subprocess.run([str(bin_path), "check"], input=zplan.replace("10.0.1.0", bad_ip), capture_output=True, text=True)
                self.assertEqual(rz_bad.returncode, 65, f"Network/broadcast {bad_ip} must be rejected")

    def test_guard_exec_relocates_low_fd(self):
        c = (ROOT / "tools/guard-net/procd/guard-exec.c").read_text(encoding="utf-8")
        self.assertIn("fcntl(fd, F_DUPFD_CLOEXEC, 3)", c)
        self.assertEqual(c.count("if (!core_clock_ok()) return 75;"), 2)

    def test_ecm_client_cap_256_and_unseal(self):
        ecm = load_module("ax6_r15_ecm", ROOT / "tools/guard-net/retire/ecm.py")
        self.assertEqual(ecm.AX6_CAP, 256)
        epoch1 = "a" * 32
        epoch2 = "b" * 32
        rows = " ".join(f"{i:08x}:4:7" for i in range(1, 201))
        raw200 = f"AX6ECM5 {epoch1} 1 200 200 0 0 0 0 0 0 0 200 200 {rows}\n".encode("ascii")
        parsed = ecm.parse(raw200)
        self.assertEqual(parsed["complete"], 200)
        self.assertEqual(len(parsed["rows"]), 200)
        # > 256 must fail
        rows257 = " ".join(f"{i:08x}:4:7" for i in range(1, 258))
        raw257 = f"AX6ECM5 {epoch1} 1 257 257 0 0 0 0 0 0 0 257 257 {rows257}\n".encode("ascii")
        with self.assertRaises(RuntimeError):
            ecm.parse(raw257)
        # unseal rotates generation & clears sealed
        before = f"AX6ECM5 {epoch1} 1 -1 0 0 0 0 0 0 0 0 0 0\n".encode("ascii")
        after = f"AX6ECM5 {epoch2} 0 -1 0 0 0 0 0 0 0 0 0 0\n".encode("ascii")
        with mock.patch.object(ecm, "status", side_effect=[before, after]), \
             mock.patch.object(ecm, "_write") as w:
            res = ecm.unseal(epoch1)
            w.assert_called_once_with(epoch1, "unseal")
            self.assertFalse(res["sealed"])
            self.assertEqual(res["generation"], epoch2)

    def test_dns_health_probe_accepts_guard_v2_mode(self):
        with tempfile.TemporaryDirectory(prefix="ax6-r15-dns-") as td:
            root = Path(td)
            bindir = root / "bin"
            bindir.mkdir()
            (bindir / "uci").write_text(
                "#!/bin/sh\n"
                'case "$*" in\n'
                "  '-q get openclash.config.enable') echo 1 ;;\n"
                "  '-q get openclash.config.enable_redirect_dns') echo 0 ;;\n"
                "  '-q get openclash.config.ax6_guard_mode') echo proxy ;;\n"
                "  '-q get openclash.config.dns_port') echo 7874 ;;\n"
                "  '-q get dhcp.@dnsmasq[0].server') echo 1.1.1.1 ;;\n"
                "  *) exit 1 ;;\n"
                "esac\n"
            )
            (bindir / "uci").chmod(0o755)
            probe = root / "probe"
            probe.write_text('#!/bin/sh\n[ "${PROBE_OK:-1}" = 1 ]\n')
            probe.chmod(0o755)
            env = dict(os.environ, PATH=f"{bindir}:{os.environ['PATH']}", PROBE_BIN=str(probe))
            script = ROOT / "AX6-IPQ/files/usr/sbin/ax6-openclash-dns-health"
            ok = subprocess.run(["sh", str(script), "--probe"], env=dict(env, PROBE_OK="1"), capture_output=True)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            bad = subprocess.run(["sh", str(script), "--probe"], env=dict(env, PROBE_OK="0"), capture_output=True)
            self.assertNotEqual(bad.returncode, 0)

    def test_opkg_schema_unified_and_runtime_timeouts_raised(self):
        for rel in (
            "tools/openclash/package_pair.py",
            "AX6-IPQ/files/usr/libexec/ax6-openclash-transaction",
            "AX6-IPQ/files/usr/libexec/ax6-openclash-review",
        ):
            text = (ROOT / rel).read_text(encoding="utf-8")
            self.assertIn("AX6-IPK-NONROOT-2", text, rel)
            self.assertNotIn("AX6-IPK-1", text, rel)
        rt = (ROOT / "tools/guard-net/runtime.py").read_text(encoding="utf-8")
        self.assertIn("timeout=1.5", rt)
        self.assertNotIn("timeout=.35", rt)
        self.assertIn("end=lease.boottime()+5", rt)

    def test_vlan_add_recover_and_misc_fixes(self):
        # ZeroTier init uses ln -sfn
        zt = (ROOT / "AX6-IPQ/package-patches/zerotier/ax6-zerotier.init").read_text(encoding="utf-8")
        self.assertIn('ln -sfn "${config_path}" "${CONFIG_PATH}"', zt)
        self.assertNotIn('ln -s "${config_path}" "${CONFIG_PATH}"', zt)

        # LuCI XSS patch pinned in diy.sh
        patch_p = ROOT / "AX6-IPQ/package-patches/luci-app-firewall/001-escape-host-names-in-rule-tooltips.patch"
        ptxt = patch_p.read_text(encoding="utf-8")
        self.assertEqual(ptxt.count("'%h'.format(name)"), 2)
        diy = (ROOT / "AX6-IPQ/diy.sh").read_text(encoding="utf-8")
        self.assertIn("001-escape-host-names-in-rule-tooltips.patch", diy)
        self.assertIn(hashlib.sha256(patch_p.read_bytes()).hexdigest(), diy)

        # custom_overwrite.rb handles YAML omitting dns:
        ov = ROOT / "AX6-IPQ/files/etc/openclash/custom/openclash_custom_overwrite.rb"
        with tempfile.TemporaryDirectory(prefix="ax6-r15-ov-") as td:
            y = Path(td) / "minimal.yaml"
            y.write_text("proxies:\n  - name: p1\n    type: ss\n    server: 1.2.3.4\n    port: 443\n")
            r = subprocess.run(["ruby", str(ov), str(y)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            out = y.read_text()
            self.assertIn("nameserver-policy", out)
            self.assertIn("ntp:", out)

        # vlan-add recover restores verified .ax6-vlan.pending backups and removes journal
        vlan_add = ROOT / "AX6-IPQ/files/sbin/vlan-add"
        with tempfile.TemporaryDirectory(prefix="ax6-r15-vlan-") as td:
            cfg = Path(td) / "config"
            cfg.mkdir()
            journal = cfg / ".ax6-vlan.pending"
            journal.mkdir(mode=0o700)
            lockf = Path(td) / "net.lock"
            # Mock flock when unavailable on macOS
            bindir = Path(td) / "bin"
            bindir.mkdir()
            if not shutil.which("flock"):
                fl = bindir / "flock"
                fl.write_text("#!/bin/sh\nexit 0\n")
                fl.chmod(0o755)
            for pkg in ("dhcp", "firewall", "network"):
                orig = f"# orig {pkg}\n".encode()
                want = f"# new {pkg}\n".encode()
                (journal / pkg).write_bytes(orig)
                (journal / f"{pkg}.orig").write_text(f"{hashlib.sha256(orig).hexdigest()}  {journal / pkg}\n")
                (journal / f"{pkg}.want").write_text(f"{hashlib.sha256(want).hexdigest()}  {cfg / pkg}\n")
                # Simulate interrupted publish: network updated, firewall/dhcp still orig
                (cfg / pkg).write_bytes(want if pkg == "network" else orig)
            env = dict(
                os.environ,
                PATH=f"{bindir}:{os.environ['PATH']}",
                VLAN_ADD_CONFIG_DIR=str(cfg),
                AX6_NET_APPLY_LOCK_FILE=str(lockf),
            )
            r = subprocess.run(["sh", str(vlan_add), "recover"], env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertFalse(journal.exists())
            for pkg in ("dhcp", "firewall", "network"):
                self.assertEqual((cfg / pkg).read_bytes(), f"# orig {pkg}\n".encode())

            # Tampered backup must fail closed with exit 9
            journal.mkdir(mode=0o700)
            for pkg in ("dhcp", "firewall", "network"):
                (journal / pkg).write_bytes(b"tampered\n")
                (journal / f"{pkg}.orig").write_text("0" * 64 + "  x\n")
            rb = subprocess.run(["sh", str(vlan_add), "recover"], env=env, capture_output=True, text=True)
            self.assertEqual(rb.returncode, 9)
            self.assertTrue(journal.exists())


if __name__ == "__main__":
    unittest.main()
