#!/usr/bin/env python3
"""Strict unit tests for AX6 Stage 1 Wave 1 (R16-A slimming + R16-B UPX closure + R16-D ordered256)."""

import hashlib
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]


def parse_kconfig(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw in path.read_text().splitlines():
        line = raw.strip()
        m = re.match(r"^(CONFIG_[A-Za-z0-9._+-]+)=(.*)$", line)
        if m:
            values[m.group(1)] = m.group(2)
            continue
        m = re.match(r"^# (CONFIG_[A-Za-z0-9._+-]+) is not set$", line)
        if m:
            values[m.group(1)] = "n"
    return values


class TestAx6R16Wave1Slimming(unittest.TestCase):
    def test_r16a_pruned_packages_disabled_in_both_configs_and_extra(self) -> None:
        pruned = [
            "e2fsprogs", "f2fsck", "mkf2fs", "losetup",
            "kmod-fs-ext4", "kmod-fs-f2fs",
            "kmod-phy-aquantia", "kmod-ath11k-pci", "kmod-qrtr-mhi", "kmod-mhi-bus",
            "kmod-qca-nss-crypto", "kmod-cryptodev", "kmod-crypto-kpp", "kmod-mii",
            "libupnpp", "libnpupnp", "libupnp", "miniupnpc",
            "rsync", "liblua5.3",
            "openvpn-openssl", "luci-app-openvpn-server", "openvpn-easy-rsa",
            "kmod-ipt-conntrack", "kmod-ipt-nat", "kmod-ipt-extra",
            "msd_lite", "luci-app-msd_lite", "socat", "luci-app-autoreboot",
        ]
        for rel in ("AX6-IPQ/.config-stock", "AX6-IPQ/.config-expand"):
            cfg = parse_kconfig(ROOT / rel)
            for pkg in pruned:
                self.assertEqual(cfg.get(f"CONFIG_PACKAGE_{pkg}", "n"), "n", f"{rel} still enables {pkg}")
        extra = (ROOT / "AX6-IPQ/nss-extra.config").read_text()
        self.assertNotIn("CONFIG_PACKAGE_kmod-mii=y", extra)

    def test_r16a_active_services_openclash_ui_and_nss_kmods_preserved(self) -> None:
        must_keep = [
            "ddns-go", "luci-app-ddns-go",
            "zerotier", "libminiupnpc",
            "luci-compat", "luci-lua-runtime", "lua",
            "kmod-bonding", "kmod-vxlan", "kmod-qca-nss-drv-gre",
            "sqm-scripts-nss", "vim", "vlmcsd", "miniupnpd-nftables",
        ]
        for rel in ("AX6-IPQ/.config-stock", "AX6-IPQ/.config-expand"):
            cfg = parse_kconfig(ROOT / rel)
            for pkg in must_keep:
                self.assertEqual(cfg.get(f"CONFIG_PACKAGE_{pkg}"), "y", f"{rel} lost required {pkg}")

    def test_r16a5_ruby_bigdecimal_ext_excluded_and_sha_pinned(self) -> None:
        patch_path = ROOT / "AX6-IPQ/package-patches/ruby/001-bundled-gem-file-lists.patch"
        patch_bytes = patch_path.read_bytes()
        patch_text = patch_bytes.decode()
        self.assertIn("+/usr/lib/ruby/gems/$(PKG_ABI_VERSION)/gems/bigdecimal-4.0.1/ext\n", patch_text)
        patch_sha = hashlib.sha256(patch_bytes).hexdigest()
        diy = (ROOT / "AX6-IPQ/diy.sh").read_text()
        self.assertIn(patch_sha, diy)

    def test_r16d_ordered256_consistent_across_config_diy_manifest_and_post_hashes(self) -> None:
        stock = parse_kconfig(ROOT / "AX6-IPQ/.config-stock")
        expand = parse_kconfig(ROOT / "AX6-IPQ/.config-expand")
        self.assertEqual(stock.get("CONFIG_TARGET_SQUASHFS_BLOCK_SIZE"), "256")
        self.assertEqual(expand.get("CONFIG_TARGET_SQUASHFS_BLOCK_SIZE"), "256")

        diy = (ROOT / "AX6-IPQ/diy.sh").read_text()
        self.assertIn('prepare-rootfs-layout.py" ordered256', diy)
        self.assertNotIn('prepare-rootfs-layout.py" arm64512', diy)

        manifest = json.loads((ROOT / "AX6-IPQ/package-patches/rootfs/manifest.json").read_text())["ordered256"]
        post_lines = dict(
            line.split("  ", 1)[::-1]
            for line in (ROOT / ".github/ax6-r13-post.sha256").read_text().splitlines()
            if "  " in line
        )
        for rel in ("include/image.mk", "target/linux/qualcommax/image/Makefile", "target/linux/qualcommax/ipq807x/config-default"):
            self.assertEqual(post_lines.get(rel), manifest[rel], f"ax6-r13-post.sha256 drift for {rel}")

    def test_r16b_upx_clash_meta_core_sha_three_point_sync(self) -> None:
        lock = (ROOT / ".github/ax6-nss-lock.env").read_text()
        m_lock = re.search(r"^OPENCLASH_CORE_SHA256_PIN=([0-9a-f]{64})$", lock, re.M)
        self.assertIsNotNone(m_lock)
        expected = m_lock.group(1)

        guard_exec = (ROOT / "tools/guard-net/procd/guard-exec.c").read_text()
        self.assertIn(f'#define CORE_SHA "{expected}"', guard_exec)

        v2 = (ROOT / ".github/scripts/verify-ax6-guard-v2.py").read_text()
        self.assertIn(f"digest == '{expected}'", v2)

    def test_r16_workflow_rootfs_guards_present_and_sc2251_safe(self) -> None:
        wf = (ROOT / ".github/workflows/build-AX6-NSS.yml").read_text()
        self.assertIn("bigdecimal-4.0.1/ext", wf)
        self.assertIn("Block size 262144", wf)
        self.assertIn("for pruned_pkg in", wf)
        self.assertIn("for kept_pkg in", wf)
        self.assertNotIn("! grep", wf)


if __name__ == "__main__":
    unittest.main()
