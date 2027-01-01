#!/bin/bash
set -eo pipefail

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"

# Reject unsupported source variants before cloning or downloading packages.
sh "$REPO_ROOT/.github/scripts/verify-ax6-dns-source.sh" "$PWD"
# U-18: patch the package input itself, including builds with no overlay.
python3 "$REPO_ROOT/.github/scripts/ax6-uhttpd-acl.py" apply feeds/luci/applications/luci-app-uhttpd/root/usr/share/rpcd/acl.d/luci-app-uhttpd.json
# B83: source-tree curl 8.24 override replaces the packages-feed curl. Remove
# any installed feed curl path so Kconfig does not see duplicate curl definitions.
for curl_feed in package/feeds/packages/curl package/feeds/packages/net/curl; do
  if [ -L "$curl_feed" ] || [ -d "$curl_feed" ]; then
    rm -rf "$curl_feed"
    echo "[diy.sh] Removed packages-feed curl path: $curl_feed"
  fi
done
# Diagnostic for the next build log; no match is expected after the removals.
find package/feeds -maxdepth 3 -name curl -print 2>/dev/null | sed 's/^/[diy.sh] remaining feed curl: /' || true


# Add packages from the verified build lock exported by the workflow.
clone_locked() {
  url="$1"
  commit="$2"
  destination="$3"
  [ -n "$url" ] && [ -n "$commit" ] || {
    echo "[diy.sh] missing locked source for $destination" >&2
    exit 2
  }
  rm -rf "$destination"
  git init -q "$destination"
  git -C "$destination" remote add origin "$url"
  git -C "$destination" fetch -q --depth 1 origin "$commit"
  git -C "$destination" checkout -q --detach FETCH_HEAD
  [ "$(git -C "$destination" rev-parse HEAD)" = "$commit" ] || {
    echo "[diy.sh] locked source mismatch for $destination" >&2
    exit 2
  }
}

clone_locked "$ARGON_THEME_URL" "$ARGON_THEME_COMMIT" package/luci-theme-argon
clone_locked "$ARGON_CONFIG_URL" "$ARGON_CONFIG_COMMIT" package/luci-app-argon-config
ARGON_ACTUAL_VERSION=$(sed -n 's/^PKG_VERSION:=//p' \
  package/luci-theme-argon/Makefile | head -1)
[ "$ARGON_ACTUAL_VERSION" = "$ARGON_THEME_VERSION" ] || {
  echo "[diy.sh] Argon version mismatch: expected $ARGON_THEME_VERSION, got ${ARGON_ACTUAL_VERSION:-missing}" >&2
  exit 2
}

# Verify the authenticated cgi-io security source lock. The helper is
# intentionally idempotent when the selected packages feed already contains
# the fixed source, and refuses mixed or unknown metadata.
CGI_IO_BACKPORT_HELPER="$REPO_ROOT/AX6-IPQ/scripts/apply-cgi-io-security-backport.sh"
CGI_IO_BACKPORT_PATCH="$REPO_ROOT/AX6-IPQ/package-patches/cgi-io/100-fix-malformed-post-use-after-free.patch"
[ -x "$CGI_IO_BACKPORT_HELPER" ] || {
  echo "[diy.sh] cgi-io security backport helper is missing or not executable" >&2
  exit 2
}
"$CGI_IO_BACKPORT_HELPER" feeds/packages "$CGI_IO_BACKPORT_PATCH"

# Keep the compatibility feed pin; change only its selected Vim recipe and
# selective official sign_jump fix. Unknown/partial package bytes fail closed.
python3 "$REPO_ROOT/AX6-IPQ/scripts/apply-vim-security-backport.py" apply feeds/packages

# Keep first boot from blocking on OpenVPN easy-rsa gen-dh. The package
# uci-defaults runs renewcert synchronously inside S10boot, before network.
OPENVPN_UCI="feeds/luci/applications/luci-app-openvpn-server/root/etc/uci-defaults/openvpn"
if [ -f "$OPENVPN_UCI" ]; then
  python3 "$REPO_ROOT/AX6-IPQ/scripts/apply-openvpn-deferred-cert.py" "$OPENVPN_UCI"
fi

# Update this selected daemon only; leave the compatibility feed and UCI/fw4 policy intact.
python3 "$REPO_ROOT/AX6-IPQ/scripts/apply-miniupnpd-update.py" feeds/packages
python3 -IB "$REPO_ROOT/AX6-IPQ/scripts/prepare-diagnostics.py" .

# ZeroTier explicitly requests its UDP socket buffer, so changing the global
# rmem_default cannot fix receive-queue overflow. Install an AX6-scoped package
# patch whose hunk encodes the exact upstream 1 MiB constant. Patch application
# will stop the build if a future upstream revision changes this contract.
ZEROTIER_PACKAGE="feeds/packages/net/zerotier"
ZEROTIER_BUFFER_PATCH="$REPO_ROOT/AX6-IPQ/package-patches/zerotier/100-openwrt-increase-udp-socket-buffer.patch"
if grep -q '^CONFIG_PACKAGE_zerotier=y' .config 2>/dev/null; then
  [ -f "$ZEROTIER_PACKAGE/Makefile" ] || {
    echo "[diy.sh] ZeroTier package is selected but its locked feed source is missing" >&2
    exit 2
  }
  [ -s "$ZEROTIER_BUFFER_PATCH" ] || {
    echo "[diy.sh] ZeroTier UDP buffer patch is missing" >&2
    exit 2
  }
  mkdir -p "$ZEROTIER_PACKAGE/patches"
  cp "$ZEROTIER_BUFFER_PATCH" "$ZEROTIER_PACKAGE/patches/100-openwrt-increase-udp-socket-buffer.patch"
  grep -Fq '#define ZT_UDP_DESIRED_BUF_SIZE 1048576' "$ZEROTIER_BUFFER_PATCH" || {
    echo "[diy.sh] ZeroTier UDP patch no longer documents the expected upstream value" >&2
    exit 2
  }
  echo "[diy.sh] Installed AX6 ZeroTier 4 MiB UDP socket-buffer patch"
  zt_patch=101-ax6-preserve-tap-aliases.patch
  zt_file="$REPO_ROOT/AX6-IPQ/package-patches/zerotier/$zt_patch"
  zt_make="$ZEROTIER_PACKAGE/Makefile"
  zt_orig=11ac0be8ed94325a46894f32037e6d5a6646b509b566fc5a138558d6ab088d62
  zt_next=81caa25fc6b29f3a316539d4de1e3d61d7bbbd634a32b26f4e3d5ddec1440f65
  printf '%s  %s\n' 992456635bf6f512234239d666266cc855ef8faca58df91014390183bd618e63 "$zt_file" | sha256sum -c -
  if [ "$(sha256sum "$zt_make" | cut -d' ' -f1)" = "$zt_orig" ]; then
    sed -i -e 's/^PKG_RELEASE:=1$/PKG_RELEASE:=3/' -e 's/^  DEPENDS:=+libpthread/  DEPENDS:=+ucode +ucode-mod-fs +libpthread/' "$zt_make"
  fi
  printf '%s  %s\n' "$zt_next" "$zt_make" | sha256sum -c -
  install_zt_service() {
    local target="$ZEROTIER_PACKAGE/files/$1"
    local src="$REPO_ROOT/AX6-IPQ/$2"
    [ -f "$src" ] && [ ! -L "$src" ] || exit 2
    printf '%s  %s\n' "$4" "$src" | sha256sum -c -
    [ -f "$target" ] && [ ! -L "$target" ] || exit 2
    if [ "$(sha256sum "$target" | cut -d' ' -f1)" = "$3" ]; then
      install -m 0755 "$src" "$target"
    fi
    printf '%s  %s\n' "$4" "$target" | sha256sum -c -
    [ -x "$target" ] || exit 2
  }
  install_zt_service etc/init.d/zerotier package-patches/zerotier/ax6-zerotier.init 689a554cfab9d634e1bf968deae76828d9d94b84abe0ba979317656ad4e57d4a 933dfc7dc61744a7fb71d10506324a269d24916f90cbb6f90e7ac54cd9204e28
  install_zt_service usr/bin/zerotier-fw4 files/usr/bin/zerotier-fw4 43ff33155bd2dec0635ca7ac2fb71c16de1896c84d4c29e330e475a8b7308126 cdcf00fa78015462dcc222ddf7f94a959976e6c9153eb18fab20ad6fa3f9c809
  cp "$zt_file" "$ZEROTIER_PACKAGE/patches/$zt_patch"
  echo "[diy.sh] Locked ZeroTier TAP address rollover and cache refresh"
fi

# Argon: 侧边栏 brand 字号从 1.8rem 调整为 1.7rem
sed -i 's/font-size: 1.8rem/font-size: 1.7rem/' package/luci-theme-argon/htdocs/luci-static/argon/css/cascade.css 2>/dev/null || true

# OpenClash: 预置 Meta 核心到固件, 避免首次启动时的网络下载 (aarch64, ~10MB)
# OpenClash must keep tracking upstream ref (lint policy); only the metacubexd
# gh-pages UI moved between H02 and H02b, so pin only that UI to H02 provenance.
METACUBEXD_COMMIT_PIN="${METACUBEXD_COMMIT_PIN:-12412b3534fb9c17ab6bff2c541f0b06fe2b2af3}"
METACUBEXD_ARCHIVE_SHA256_PIN="${METACUBEXD_ARCHIVE_SHA256_PIN:-ae7db53f9195130d5ab6ee74906596bb5faaea769b67978d70da023df3895027}"
for rev in "$OPENCLASH_REF" "$OPENCLASH_CORE_COMMIT_PIN" "$METACUBEXD_COMMIT_PIN"; do
  [[ "$rev" =~ ^[0-9a-f]{40}$ ]] || { echo "Unpinned external source" >&2; exit 2; }
done
OPENCLASH_CORE_COMMIT="$OPENCLASH_CORE_COMMIT_PIN"
CORE_URL="https://raw.githubusercontent.com/vernesong/OpenClash/${OPENCLASH_CORE_COMMIT}/master/meta/clash-linux-arm64.tar.gz"
CORE_DEST="files/etc/openclash/core"
mkdir -p "$CORE_DEST"
echo "[diy.sh] Downloading OpenClash Meta core..."
curl -fsSL --retry 3 --retry-delay 10 -o /tmp/clash_core.tar.gz "$CORE_URL"
printf '%s  %s\n' "$OPENCLASH_CORE_ARCHIVE_SHA256_PIN" /tmp/clash_core.tar.gz | sha256sum -c -
tar tzf /tmp/clash_core.tar.gz | grep -Fqx 'clash' || {
  echo "[diy.sh] OpenClash Meta archive does not contain the expected clash binary" >&2
  exit 2
}
tar xzf /tmp/clash_core.tar.gz -C "$CORE_DEST/" clash
mv "$CORE_DEST/clash" "$CORE_DEST/clash_meta"
printf '%s  %s\n' "$OPENCLASH_CORE_SHA256_PIN" "$CORE_DEST/clash_meta" | sha256sum -c -
chmod +x "$CORE_DEST/clash_meta"
readelf -h "$CORE_DEST/clash_meta" 2>/dev/null | grep -Eq '^  Machine:[[:space:]]+AArch64$' || {
  echo "[diy.sh] OpenClash Meta core is not an AArch64 ELF binary" >&2
  exit 2
}
echo "[diy.sh] OpenClash Meta AArch64 core installed"
rm -f /tmp/clash_core.tar.gz

# OpenClash: download metacubexd by the immutable METACUBEXD_COMMIT_PIN so the
# final rootfs can be traced and reproduced. METACUBEXD_REF ('gh-pages') is
# provenance metadata only and is NOT used as the fetch reference.
DASH_DIR="files/usr/share/openclash/ui"
METACUBEXD_REPO="https://github.com/MetaCubeX/metacubexd.git"
METACUBEXD_REF="gh-pages"
name="metacubexd"
repo="$METACUBEXD_REPO"
branch="$METACUBEXD_REF"
# B83-H02c: use H02-verified metacubexd commit/archive instead of moving gh-pages.
commit="$METACUBEXD_COMMIT_PIN"
owner_repo="${repo#https://github.com/}"
owner_repo="${owner_repo%.git}"
url="https://codeload.github.com/${owner_repo}/zip/${commit}"
archive="/tmp/${name}.zip"
extract_dir="/tmp/${name}_extract"
mkdir -p "$DASH_DIR"
echo "[diy.sh] Downloading $name dashboard at $commit..."
curl -fsSL --retry 3 --retry-delay 10 -o "$archive" "$url"
printf '%s  %s\n' "$METACUBEXD_ARCHIVE_SHA256_PIN" "$archive" | sha256sum -c -
if unzip -Z1 "$archive" | grep -Eq '(^/|(^|/)\.\.(/|$))'; then
  echo "[diy.sh] Unsafe path in $name dashboard archive" >&2
  exit 2
fi
rm -rf "$extract_dir" "${DASH_DIR:?}/${name}"
mkdir -p "$extract_dir"
unzip -qo "$archive" -d "$extract_dir"
set -- "$extract_dir"/*
[ "$#" -eq 1 ] && [ -d "$1" ] || {
  echo "[diy.sh] $name dashboard archive has an unexpected layout" >&2
  exit 2
}
mv "$1" "$DASH_DIR/${name}"
[ -f "$DASH_DIR/${name}/index.html" ] || {
  echo "[diy.sh] $name dashboard index.html is missing" >&2
  exit 2
}
METACUBEXD_COMMIT="$commit"
METACUBEXD_ARCHIVE_SHA256=$(sha256sum "$archive" | awk '{print $1}')
[ "$METACUBEXD_ARCHIVE_SHA256" = "$METACUBEXD_ARCHIVE_SHA256_PIN" ] || {
  echo "[diy.sh] metacubexd archive SHA mismatch: $METACUBEXD_ARCHIVE_SHA256 != $METACUBEXD_ARCHIVE_SHA256_PIN" >&2
  exit 2
}
rm -rf "$extract_dir" "$archive"
echo "[diy.sh] $name dashboard installed"

# The revision is an immutable Git object in the reviewed build lock.
rm -rf package/feeds/luci/luci-app-openclash
OPENCLASH_RESOLVED_COMMIT="$OPENCLASH_REF"
clone_locked "$OPENCLASH_URL" "$OPENCLASH_RESOLVED_COMMIT" package/luci-app-openclash-source
OPENCLASH_ACTUAL_COMMIT=$(git -C package/luci-app-openclash-source rev-parse HEAD)
[ "$OPENCLASH_ACTUAL_COMMIT" = "$OPENCLASH_RESOLVED_COMMIT" ] || {
  echo "[diy.sh] OpenClash resolved/checked-out commit mismatch" >&2
  exit 2
}
OPENCLASH_ACTUAL_VERSION=$(sed -n 's/^PKG_VERSION:=//p' \
  package/luci-app-openclash-source/luci-app-openclash/Makefile | head -1)
mv package/luci-app-openclash-source/luci-app-openclash package/luci-app-openclash
rm -rf package/luci-app-openclash-source
# Genmini C2: the upstream OpenClash package itself also ships zashboard.
# Remove it from the package root (the diy download loop was already removed).
ZASHBOARD_DIR="package/luci-app-openclash/root/usr/share/openclash/ui/zashboard"
rm -rf "$ZASHBOARD_DIR"
if [ -e "$ZASHBOARD_DIR" ]; then
  echo "[diy.sh] ERROR: upstream OpenClash zashboard directory could not be removed" >&2
  exit 2
fi
echo "[diy.sh] Removed upstream OpenClash zashboard dashboard (C2)"
python3 -IB "$REPO_ROOT/AX6-IPQ/scripts/prepare-dashboard.py" stage
"$REPO_ROOT/.github/scripts/enforce-openclash-keep-policy.sh" apply \
  package/luci-app-openclash/root/etc/uci-defaults/luci-openclash
"$REPO_ROOT/.github/scripts/inject-openclash-zerotier-hook.sh" \
  package/luci-app-openclash/root/etc/init.d/openclash
"$REPO_ROOT/.github/scripts/inject-openclash-rom-core-guard.sh" apply \
  package/luci-app-openclash/root/etc/init.d/openclash
"$REPO_ROOT/.github/scripts/inject-openclash-r11-reload-fix.sh" \
  package/luci-app-openclash/root/etc/init.d/openclash
python3 "$REPO_ROOT/.github/scripts/inject-openclash-dns-scope.py" apply \
  package/luci-app-openclash/root/etc/init.d/openclash
python3 "$REPO_ROOT/.github/scripts/inject-openclash-proxy-scope.py" apply \
  package/luci-app-openclash/root/etc/init.d/openclash
python3 "$REPO_ROOT/.github/scripts/inject-openclash-v6-tun-reload-fix.py" apply \
  package/luci-app-openclash/root/etc/init.d/openclash
python3 "$REPO_ROOT/.github/scripts/inject-openclash-startup-reload-guards.py" apply \
  package/luci-app-openclash/root/etc/init.d/openclash
python3 "$REPO_ROOT/.github/scripts/inject-openclash-apply-serialization.py" apply \
  package/luci-app-openclash/root/etc/init.d/openclash
python3 "$REPO_ROOT/.github/scripts/inject-openclash-state-generation.py" apply \
  package/luci-app-openclash/root/etc/init.d/openclash
python3 "$REPO_ROOT/.github/scripts/inject-openclash-rt09-rt13-upstream-fixes.py" apply \
  package/luci-app-openclash/root/etc/init.d/openclash
"$REPO_ROOT/.github/scripts/inject-openclash-c02-reload-budget.sh" \
  package/luci-app-openclash/root/etc/init.d/openclash
"$REPO_ROOT/.github/scripts/inject-openclash-pf04-watchdog-guard.sh" \
  package/luci-app-openclash/root/usr/share/openclash/openclash_watchdog.sh
python3 "$REPO_ROOT/.github/scripts/inject-openclash-history-lock.py" apply \
  package/luci-app-openclash/root/usr/share/openclash/openclash_history_get.sh
python3 "$REPO_ROOT/.github/scripts/inject-openclash-subscription.py" apply \
  package/luci-app-openclash/root/usr/share/openclash/openclash.sh
# The cooperative watchdog requires PF-04. The job registry checks the
# subscriber's admission and cleanup anchors before patching its peers.
python3 "$REPO_ROOT/.github/scripts/inject-openclash-subscription.py" apply-watchdog \
  package/luci-app-openclash/root/usr/share/openclash/openclash_watchdog.sh
python3 "$REPO_ROOT/.github/scripts/inject-openclash-task-lock.py" apply \
  package/luci-app-openclash/root/usr/share/openclash
python3 "$REPO_ROOT/.github/scripts/inject-openclash-debug.py" apply package/luci-app-openclash/root/usr/share/openclash/openclash_debug.sh
python3 "$REPO_ROOT/.github/scripts/inject-openclash-plugin-luci.py" apply package/luci-app-openclash
"$REPO_ROOT/AX6-IPQ/scripts/check-openclash-runtime-contract.sh" \
  package/luci-app-openclash/root/etc/init.d/openclash
printf '%s\n' "$OPENCLASH_ACTUAL_VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || {
  echo "[diy.sh] OpenClash PKG_VERSION is missing or non-numeric" >&2
  exit 2
}
printf '%s\n' "$OPENCLASH_ACTUAL_COMMIT" | grep -Eq '^[0-9a-f]{40}$' || {
  echo "[diy.sh] OpenClash commit is not a full SHA" >&2
  exit 2
}
{
  echo "OPENCLASH_ACTUAL_VERSION=$OPENCLASH_ACTUAL_VERSION"
  echo "OPENCLASH_RESOLVED_COMMIT=$OPENCLASH_RESOLVED_COMMIT"
  echo "OPENCLASH_ACTUAL_COMMIT=$OPENCLASH_ACTUAL_COMMIT"
  echo "OPENCLASH_CORE_COMMIT=$OPENCLASH_CORE_COMMIT"
  echo "OPENCLASH_CORE_URL=$CORE_URL"
  echo "OPENCLASH_CORE_SHA256=$(sha256sum "$CORE_DEST/clash_meta" | awk '{print $1}')"
  echo "METACUBEXD_REPO=$METACUBEXD_REPO"
  # METACUBEXD_REF is provenance metadata only; METACUBEXD_COMMIT is authoritative.
  echo "METACUBEXD_REF=$METACUBEXD_REF"
  echo "METACUBEXD_COMMIT=$METACUBEXD_COMMIT"
  echo "METACUBEXD_ARCHIVE_SHA256=$METACUBEXD_ARCHIVE_SHA256"
} > .openclash-build.env
echo "[diy.sh] OpenClash ${OPENCLASH_ACTUAL_VERSION} from ${OPENCLASH_ACTUAL_COMMIT}"

# ----------------------------------------------------
# 禁用 FullCone + 切断 firewall4→kmod-nft-offload→kmod-nf-flow 依赖链
# FullCone 的 kmod-nft-fullcone 由 firewall4 DEPENDS 里的 +kmod-nft-fullcone
# 自动 select; 仅改 .config 会被 defconfig 重新拉回。在 defconfig 前删除依赖。
# NSS ECM owns connection acceleration. firewall4's kmod-nft-offload dependency
# pulls in the generic nf_flow_table path, which conflicts with that ownership.
# Remove the dependency before defconfig so it cannot be selected again.
# ----------------------------------------------------
FW4_MK="package/network/config/firewall4/Makefile"
if [ -f "$FW4_MK" ]; then
  sed -i 's/+kmod-nft-fullcone //' "$FW4_MK"
  if grep -q '+kmod-nft-fullcone' "$FW4_MK"; then
    echo "[diy.sh] ERROR: firewall4 still selects kmod-nft-fullcone" >&2
    exit 2
  fi
  echo "[diy.sh] Removed +kmod-nft-fullcone from firewall4 DEPENDS (FullCone disabled)"
  if grep -q '^CONFIG_PACKAGE_kmod-qca-nss-drv=y' .config 2>/dev/null; then
    sed -i 's/+kmod-nft-offload //' "$FW4_MK"
    echo "[diy.sh] Removed +kmod-nft-offload from firewall4 DEPENDS (NSS provides offload)"
  fi
fi

# ----------------------------------------------------
# NSS fork 自定义脚本修复 (针对 immortalwrt-nss / VIKINGYFY 上游问题)
# ----------------------------------------------------

# (a) 11 个 api-*.sh 缺 shebang(SC2148):被 sysupgrade for-source 时无影响,
#     但加上更稳健;即使被裸跑也能给出明确错误。
APIDIR="target/linux/qualcommax/base-files/lib/upgrade"
if [ -d "$APIDIR" ]; then
  for f in "$APIDIR"/api-*.sh "$APIDIR"/../functions/bootconfig.sh; do
    [ -f "$f" ] || continue
    if ! head -n 1 "$f" | grep -q '^#!'; then
      sed -i '1i #!/bin/sh' "$f"
    fi
  done
fi

# (b) 删除问题反模式 999_auto-restart.sh
#     uci-defaults 阶段重启 network/odhcpd/rpcd 易死锁,procd 后续会自然装载。
rm -f target/linux/qualcommax/base-files/etc/uci-defaults/999_auto-restart.sh

# (c) 992_set-nss-load.sh: 非贪婪 sed 修复已推送至 nss-fork,此处不再覆盖

# (d) 防御 993_set-ecm-conntrack.sh: 旧版 nss-fork 还有此文件时加防御
# 幂等:已修复的源文件不再重复追加 guard
NSS_ECM="target/linux/qualcommax/base-files/etc/uci-defaults/993_set-ecm-conntrack.sh"
# shellcheck disable=SC2016
# 双单引号故意的:grep 模式与 sed 写入内容都需要字面 $FILE,而非 shell 展开
if [ -f "$NSS_ECM" ] && ! grep -q '\[ -f "\$FILE" \] || exit 0' "$NSS_ECM" 2>/dev/null; then
  sed -i '/^FILE=/a [ -f "$FILE" ] || exit 0' "$NSS_ECM"
fi

# (e) 991_set-network.sh: global packet_steering policy is supplied by nss-fork;
# Boot Guard removes obsolete per-device copies left by older source revisions.

# (f) qca-nss-pbuf fix now lives in the locked source commit; no build-time
#     patch is needed here.

# (g) [removed] 235-003 skip — NSS/mac80211 patches are maintained in the
#     locked source tree; no external NSS feed or runtime patch skipping is used.

# ----------------------------------------------------
# AX6 硬件适配(变体感知)
# ----------------------------------------------------
# 两种 SKU 通过 .config 选择,DT 这里只补扩容版分区。
#
# (1) SMEM/custom U-Boot (redmi,ax6-stock):
#       DTS 从 MIBIB/SMEM 读取实际分区。本仓主构建面向 rootfs=0x06640000
#       的 128MiB NAND 合并布局。源码升级预检会拒绝装不进当前分区的镜像。
#       原厂双 0x023c0000 槽也使用相同 compatible,但不能使用本仓完整镜像。
#
# (2) Expanded (redmi,ax6):
#       NAND 必须已硬件改装到 ≥256MiB,否则刷下去会变砖!
#       — kernel-DT 写死 rootfs 大小,需匹配实际 NAND
#
# 共用: ath11k fw_mem_mode=1 (MID, ~32MB, DTS 已指定 qcom,ath11k-fw-memory-mode=<1>)
AX6_DTS="target/linux/qualcommax/dts/ipq8071-ax6.dts"
if [ -f "$AX6_DTS" ]; then
  # ath11k 保持 MID 模式 (<1>=16MB/radio, ~32MB total)
  # 不改为 FULL (<0>) — FULL 需要 ~100MB DMA 连续内存,
  # CMA 不足时固件加载失败会导致内核 panic + 看门狗重启
  # 如需启用 FULL 模式,先确认 CMA 池 >= 128MB

  # Expanded 变体:256MiB NAND 才能用,扩 rootfs 到 ~210 MiB
  # 通过 .config 中的 CONFIG_TARGET_PROFILE 检测构建变体
  if [ -f .config ] && grep -q '^CONFIG_TARGET_PROFILE="DEVICE_redmi_ax6"$' .config; then
    echo "[diy.sh] Expanded variant detected (256MB NAND assumed) — patching rootfs reg"
    sed -i 's|reg[ \t]*=[ \t]*<0x0*2dc0000 0x0*5220000>;|reg = <0x02dc0000 0x0C000000>;  /* AX6-build: expanded 256MiB NAND, rootfs 192 MiB, 18 MiB UBI reserve */|' "$AX6_DTS"
    if grep -q '<0x0*2dc0000 0x0*5220000>' "$AX6_DTS"; then
      echo "[diy.sh] ERROR: DTS still contains old rootfs reg" >&2; exit 1
    fi
    if ! grep -q '<0x02dc0000 0x0C000000>' "$AX6_DTS"; then
      echo "[diy.sh] ERROR: DTS missing new EXPAND rootfs reg" >&2; exit 1
    fi
  else
    echo "[diy.sh] Stock variant — DT partition layout untouched (Xiaomi SMEM)"
  fi
fi

# ----------------------------------------------------

# Argon theme conflict resolution
[ -d "feeds/luci/themes/luci-theme-argon" ] && rm -rf feeds/luci/themes/luci-theme-argon
[ -d "feeds/luci/applications/luci-app-argon-config" ] && rm -rf feeds/luci/applications/luci-app-argon-config

# 修改默认IP
sed -i 's/192.168.1.1/192.168.5.1/g' package/base-files/files/bin/config_generate

# 修改版本标识为 Redmi AX6
# openwrt_release 模板使用 %D 占位符, 被 VERSION_SED_SCRIPT 替换
# 必须在模板层面修改 %D, 这样 build 系统填充时保持我们的值
TEMPLATE="package/base-files/files/etc/openwrt_release"
if [ -f "$TEMPLATE" ]; then
  sed -i "s/DISTRIB_ID='%D'/DISTRIB_ID='Redmi AX6'/g" "$TEMPLATE"
  sed -i "s/DISTRIB_DESCRIPTION='%D/DISTRIB_DESCRIPTION='Redmi AX6/g" "$TEMPLATE"
  sed -i "s/DISTRIB_DESCRIPTION='%d/DISTRIB_DESCRIPTION='Redmi AX6/g" "$TEMPLATE"
  echo "[diy.sh] Branding changed to Redmi AX6 in release template"
fi

# AX6 guard is compiled by the selected OpenWrt target toolchain.
test -f .config
test ! -L package/ax6-guard
if [ -e package/ax6-guard ]; then
  diff -r --no-dereference "$SCRIPT_DIR/ax6-guard" package/ax6-guard
else
  cp -R "$SCRIPT_DIR/ax6-guard" package/ax6-guard
fi
guard_config=$(mktemp .config.guard.XXXXXX)
sed '/^CONFIG_PACKAGE_ax6-guard=/d; /^# CONFIG_PACKAGE_ax6-guard is not set$/d' .config > "$guard_config"
mv "$guard_config" .config
printf '\nCONFIG_PACKAGE_ax6-guard=y\n' >> .config
chmod 700 ./files/usr/libexec/ax6-openclash-review ./files/usr/libexec/ax6-guard-trust

for dir in ./files/etc/uci-defaults ./files/etc/init.d ./files/sbin ./files/usr/sbin ./files/etc/hotplug.d; do
  [ -d "$dir" ] || continue
  find "$dir" -type f -exec chmod +x {} +
done

# 启用仅负责 NSS 数据路径冲突项的 Boot Guard、静态国家码服务和 ZeroTier 规则协调器。
# IRQ/RPS 自动策略由上游 qualcommax 脚本统一管理;
# /usr/sbin/ax6-irq-affinity 保留为手动基准测试工具,不在启动或 WiFi hotplug 时覆盖上游。
mkdir -p ./files/etc/rc.d
chmod 755 ./files/usr/libexec/ax6-openclash-transaction ./files/etc/init.d/ax6-openclash-recover
( cd ./files/etc/rc.d && ln -sf ../init.d/ax6-openclash-recover S11ax6-openclash-recover )
( cd ./files/etc/rc.d && ln -sf ../init.d/ax6-boot-guard S12ax6-boot-guard 2>/dev/null )
( cd ./files/etc/rc.d && ln -sf ../init.d/ax6-wifi-regdom S10ax6-wifi-regdom 2>/dev/null )
( cd ./files/etc/rc.d && ln -sf ../init.d/ax6-zerotier-reconcile S91ax6-zerotier-reconcile 2>/dev/null )
( cd ./files/etc/rc.d && ln -sf ../init.d/ax6-openclash-dns-health S92ax6-openclash-dns-health 2>/dev/null )
( cd ./files/etc/rc.d && ln -sf ../init.d/ax6-zerotier-health S93ax6-zerotier-health 2>/dev/null )
( cd ./files/etc/rc.d && ln -sf ../init.d/ax6-network-invariants S95ax6-network-invariants 2>/dev/null )

# ----------------------------------------------------
# 移除空的 Plugins 菜单页（无实际插件, 仅显示空白开关）
# ----------------------------------------------------
PLUGINS_JSON=$(find . -path "*/menu.d/luci-mod-system.json" -not -path "./files/*" 2>/dev/null | head -1)
if [ -f "$PLUGINS_JSON" ]; then
    start=$(grep -n '"admin/system/plugins"' "$PLUGINS_JSON" | cut -d: -f1)
    next=$(grep -n '"admin/system/startup"' "$PLUGINS_JSON" | cut -d: -f1)
    if [ -n "$start" ] && [ -n "$next" ] && [ "$start" -lt "$next" ]; then
        sed -i "${start},$((next - 1))d" "$PLUGINS_JSON"
        echo "[diy.sh] Removed empty Plugins menu entry"
    fi
fi

# Ruby 4.0.2 installs BigDecimal and PStore as bundled gems.
# Fail before packaging on an unknown feed, recipe or result.
ruby_make=feeds/packages/lang/ruby/Makefile
ruby_fix="$SCRIPT_DIR/package-patches/ruby/001-bundled-gem-file-lists.patch"
test -f "$ruby_make" && test ! -L "$ruby_make" || exit 1
printf '%s  %s\n' 3cd3370adac59eff364f76e853d815b792f8bd44e39d64d1a9ce9175f150ea3b "$ruby_fix" | sha256sum -c -
printf '%s  %s\n' 413d28c7ef3dae1c042ba71dfa694782540c98070f27b6111ab80b8a40cb1597 "$ruby_make" | sha256sum -c -
patch -f -F0 -p1 < "$ruby_fix"
chmod 0644 "$ruby_make"
printf '%s  %s\n' 326e1c2b8046dcc2d16e4b2e9f41a23002ddb9a4f7dc716a4ec32e482f19ebb1 "$ruby_make" | sha256sum -c -

# GLib 2.88.1 must not start a fallback Git fetch during Meson configure.
glib_make=feeds/packages/libs/glib2/Makefile
glib_fix="$SCRIPT_DIR/package-patches/glib2/001-disable-optional-downloads.patch"
test -f "$glib_make" && test ! -L "$glib_make" || exit 1
printf '%s  %s\n' 74e6837e881bc46be567e1622aa7a1d3c214356f1bdf767cb567c767af8f1333 "$glib_fix" | sha256sum -c -
printf '%s  %s\n' f7f03051c66f60bd587d14e0c04b6b31410fd08b5c3f157a220a430ba91677c0 "$glib_make" | sha256sum -c -
patch -f -F0 -p1 < "$glib_fix"
chmod 0644 "$glib_make"
printf '%s  %s\n' 7a0a5fe11b77618f7db06737ffe44c47ddea40646af61962b6717a5ba2ada15c "$glib_make" | sha256sum -c -

# LuCI luci-app-firewall: backport upstream openwrt/luci@1d5ca2b3b3 Stored XSS fix
# escaping DHCP client hostnames with '%h'.format(name) in firewall rule tooltips.
luci_fw_forwards=feeds/luci/applications/luci-app-firewall/htdocs/luci-static/resources/view/firewall/forwards.js
luci_fw_rules=feeds/luci/applications/luci-app-firewall/htdocs/luci-static/resources/view/firewall/rules.js
luci_fw_fix="$SCRIPT_DIR/package-patches/luci-app-firewall/001-escape-host-names-in-rule-tooltips.patch"
test -f "$luci_fw_forwards" && test ! -L "$luci_fw_forwards" || exit 1
test -f "$luci_fw_rules" && test ! -L "$luci_fw_rules" || exit 1
printf '%s  %s\n' 88f3d0007f7f8a4a30d041f4d6abcd37b45bb900cd6c940d475043e8063352e8 "$luci_fw_fix" | sha256sum -c -
printf '%s  %s\n' 7155e8ae2a8f3b0981574ab8e2d5c40e0b9e2552e0b2e3449b0453b332fbe0fa "$luci_fw_forwards" | sha256sum -c -
printf '%s  %s\n' 4c91d8d38913ac9464076061679d7eed13f6a9d78a6bb818ffc27d409dd6767e "$luci_fw_rules" | sha256sum -c -
patch -f -F0 -p1 < "$luci_fw_fix"
chmod 0644 "$luci_fw_forwards" "$luci_fw_rules"
printf '%s  %s\n' 63afcbd6ab8d201c7f58c678a7453ad0fff2f0ca7f1e65fdd905f81afbab790f "$luci_fw_forwards" | sha256sum -c -
printf '%s  %s\n' 9267d1f097b6eb902b1829ef53783d34be8156199e002f4e281a4e565c9fcafd "$luci_fw_rules" | sha256sum -c -

# Stage after all pinned upstream and local OpenClash transformations.
# Fail if any reviewed preimage changed. Never silently switch an upstream core.
python3 -IB "$SCRIPT_DIR/scripts/prepare-rootfs-layout.py" ordered256
python3 -IB "$SCRIPT_DIR/scripts/prepare-shell-privacy.py" apply .
python3 -IB "$REPO_ROOT/.github/scripts/verify-ax6-guard-v2.py" pre .
python3 -IB "$REPO_ROOT/tools/guard-net/stage.py"
test ! -L .config
sed -i '/^CONFIG_PACKAGE_ax6-guard-net=/d; /^# CONFIG_PACKAGE_ax6-guard-net is not set$/d' .config
printf '\nCONFIG_PACKAGE_ax6-guard-net=y\n' >> .config
for guarded_file in sbin/fw4 usr/sbin/ax6-openclash-dns-health usr/sbin/ax6-openclash-fw-health usr/libexec/ax6-openclash-transaction; do
    cmp "$SCRIPT_DIR/files/$guarded_file" "./files/$guarded_file"
    chmod 0755 "./files/$guarded_file"
done
