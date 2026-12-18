# 更新日志

> **2026-06-19 安全更正:**历史 Release 中约 50-60 MB 的
> `redmi_ax6-stock` UBI/sysupgrade 产物超过 Xiaomi 原厂
> `0x023c0000`(35.75 MiB)单槽容量,不得用于原厂 STOCK 双槽布局。
> `06640000` 是 custom U-Boot/MIBIB 合并分区值，也是本仓完整 STOCK
> workflow 的实际目标。两者共享上游 `redmi,ax6-stock` compatible，
> 因此新版源码改为在 sysupgrade 前按实机 MTD 几何执行硬容量检查。

格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/),
版本号采用 release tag(`AX6_NSS_<VARIANT>_<TIMESTAMP>`)。

## Unreleased

### 变更

- B82（剩余未闭合项：state generation/applied、YAML指纹、B2-02、B-09、B3-03、E5-01；D01/D02收尾）：
  * 新 `inject-openclash-state-generation.py`：publisher 写 generation/applied/published_at，写失败删 stale state；
    apply wrapper 成功后 mark applied；get_config 紧随修复；fw-health pending<120s defer、fingerprint 加 YAML sha256；
    attempts 写移到 last-attempt 后（B3-03）。
  * leading-zero 统一拒绝（helper/fw-check accept-set 一致）；stale owned 1887 → status1/helper+revert 全 owned 清理，foreign 仍2；
  * tests：51 fw-health；新 test-openclash-state-generation.sh；runtime-contract pin；diy/lint/build 接线。
  * D-01：host usign ucert 链真实验签脚本入 preflight --upload；D-02：新 mtd12 46052e95 快照+manifest+旧快照保留；
    E5-01 preflight live mtd12 drift 默认 FAIL rc1（AX6_ACCEPT_MTD12_DRIFT=1 显式接受）；capture log。
  * 未做：A-05/A-06/B2-05/E2E/性能门/config decisions/A-01 residual；见 B82-REVIEW。
- B81（P2 A-01/E-01 apply serialization + P3 B-04 cap/A-04；含 B81-02 E3/A3/B3 修正）：
- B81（P2 A-01/E-01 apply serialization + P3 B-04 cap/A-04；含 B81-02 E3/A3/B3 修正）：
  * 新 injector `inject-openclash-apply-serialization.py`：fd8 apply mutex（12s）；
    start 后台 `ax6_apply_lock_held=0; exec 8>&- 1000>&-`；start_service 起始
    `ax6_apply_lock_release` + stop token 记录；
    restore **同步**：`exec 9>&- 1000>&-` 后 check_core_status（释放 procd/fd9，不改顺序）；
    check_core_status revert-before-apply（ax6_core_reverted；TUN/final）；
    reload firewall/manual/revert 与 stop_service revert 取 apply lock；
  * stop-intent token：stop_service 写 token，check_core_status 记录；start_fail 见 token
    变化仅 exit0，不 `enable=0`（修 start/restore 并发 stop 竞态）；
  * fw-health repair cap：同指纹最多3次失败→stuck exit2；任意 attempts 指纹变化即重置；
    stuck 检查在 cooldown 后/sleep 前并写 last-attempt；顶层成功 lock-safe 清状态；
  * A-04 timeout 文案 ~120s；
  * tests：**48** fw-health；新 test-openclash-apply-lock.sh（anchor/幂等/drift/真实flock/
    stop-token 行为/stderr 保持）；runtime-contract pin ax6_apply_lock_acquire；diy/lint/build 接线。
  * 复审：B81-01 后 R3 发现 E3-01/E3-02/A3-01/A3-02 等 P2；B81-02 已修并复核闭合；
    B81-04 修 E4-01/02/03、R2A-01（stderr 保持）；最终 init c573eddc… / fw-health 6d6ea760… / fw-check d6280372。
  * 未做：D-01/D-02、state generation、B2-02/B2-05/B-09、E2E、config decisions。
  * 未做：D-01签名/门禁文案、D-02 mtd12决策、state generation、B2-02/B2-05/B-09、E2E、config decisions。
- B80（B80 team review 后的 P1/P3 修复）：
  * B-01+B-05+B-07：fw-check non-TUN IPv4 throw 校验；IPv4 CIDR 严格校验（octet≤255/plen≤32；bare=/32；raw0要求全部7条）；
    throw 重叠判断改 CIDR overlap（与上游注释/B79一致；修正首两段octet误判；B2-01）（上游 proxy_throw_route_add、v6 reassert helper、fw-check 三处同步；与上游注释/B79一致，修首两段octet误判）；
  * B-03/B-02/B-06：non-TUN >2 duplicate 先判2；priority/duplicate 顺序；exact/fake6 selector 白名单；dead flag 与 malformed throw→2；
  * B-04（部分）：fw4 base chain hook/type 异常→2（不自动 reload 循环）；
  * A-08：effective state 路径支持 AX6_FW_EFFECTIVE_STATE；guard 测试用临时 state，不写默认 /tmp；
  * A2-01 修复：fw-check 拒绝 IPv4 CIDR 前导零；helper 归一化前导零并数字校验（防 BusyBox ash 八进制算术错）；
  * C2AB-01 修复：helper 对 raw0 fakeip_range='0' 不视为 overlap，raw0 时加全7条 throw（与 fw-check 一致）；
  * tests：43+ → 44+；fixture throw 改 init 语义（修 B-01 48/192 陷阱）；
    新增 throw-CIDR 行为测试并接入 lint/build；non-TUN throw auto repair、CIDR、raw0、selector、dead、non-TUN IPv6。
  * 未做（B81/设计）：A-01/E-01/E-02 锁/30s/procd 成套设计、state applied/generation、B-04 repair cap（仅hook/type→2）、B-09 stale1887、D-01 -T不验签文案、D-02 mtd12刷前备份决策、restart/fd9 overhaul、E2E执行级harness、配置决策。
- B79（P1 第二轮残余修复）：
  * reload flock 移到 get_config 之前（reload_service 顶部），state 发布在锁内；
    v6 injector 改为仅按 reload_service header 定位，兼容锁块在 get_config 前；
  * non-TUN duplicate<=2 归可修1（revert_firewall 两次无pref del可清2条），>2→2；
    fw-check 注释同步；
  * tests：35 fw-health tests（duplicate limit、mapped/zone canonical rejection）；
    guard测试断言 lock 在 get_config 之前/state调用2次；v6/guard 两种注入顺序 PASS。
- B78（P1 残余清理）：
  * init get_config 末尾发布 effective state（/tmp/ax6-openclash-effective.state）：
    raw en_mode、YAML/@overwrite 解析后的 fakeip_range/6、fake_ip_range6_enable 等；
    fw-health 优先读取 state，缺失回退旧解析；state hash 纳入 probe fingerprint。
  * fw-check 增加 rule priority 检查（TUN=1888；IPv4/IPv6 non-tun<32766，含真实32765；错 priority 可修1）。
  * TUN 单条错误 default route 判可修1（helper replace 可修；多条/linkdown仍2）。
  * IPv6 canonicalization：大小写/展开/裸地址 /128（iproute2 对 /128 不输出 dstlen）；canonical 比较。
  * state 在 reload lock 获取后再次发布（减少 pre-lock stale）；tests：state override/fake6 disable、priority、canonical、single wrong route、fakeip6 not:null；
    guard 测试补 get_config 锚点/state 执行；runtime-contract pin state publisher。
- B77: 复审后残余 P3 清理：
  * fw-health get() 采用与 init 一致的 @overwrite[0]→config 优先级，并处理 fakeip_range=0 /
    fakeip_range6=0 的 YAML 回退（fakeip-range/fakeip-range6），对齐 effective 配置。
  * fw-check 修正 `not` 反选规则判定（key presence，而非值）；non-TUN 歧义也归 status2；
    TUN 缺/重复 rule 仍可修1；缺 throw/fakeip6→1。
  * reload flock 改为 `flock -n`+120s 重试超时；guard 测试同步。
  * lint 在 guard apply 后补 v6 injector check（防止 anchor 回归再次漏检）。
  * 更新 mutation 测试（not:null、non-TUN 分类）；B65 实时 B77 probe PASS、约910.7ms。
- B76: 针对 B75 独立复审 P3 的根因修复：
  * TUN policy 精确分类（缺失/重复→可修1；table/mask/source/route歧义→2，避免无限重试）；utun缺失→2。
  * fw-check 新增 IPv4 TUN throw-route 探针与条件性 IPv6 fake-ip6(1887) 探针；
    fw-health 传递 fakeip_range/fakeip_range6/self-proxy/redirect 配置。
  * helper v3 在 proxy_throw_route_add 后校验7条 throw routes（弥补上游不聚合返回码）。
  * 新 startup/reload guards injector：check_core_status IPv6 TUN 策略加 ipv6_enable guard；
    reload_service 共享 flock 串行化 watchdog/fw4 include/fw-health reload。
  * 测试补齐：失败路径、throw/fakeip6自动修复、歧义/utun不重试、fakeip6条件反例、
    重复rule状态化、injector正文漂移/旧版本/guards负例；netns夹具同步。
- B75: 将 TUN reload policy helper 扩展为 IPv4+IPv6 完整恢复：
  `en_mode=*-tun/*-mix` 也恢复 default dev utun、fwmark 1888 与 throw routes；
  utun 暂缺时告警跳过；injector 校验完整 helper 正文；增加 mock-ip 行为测试。
  fw-health 现在会把 TUN policy 缺失视为可修复状态（reload manual），并加入
  B75 helper marker 合同；旧 build-AX6-IPQ workflow 同步新检查。
- B74: OpenClash R-11 v2 的 firewall/manual reload 在同步 set_firewall 后
  幂等恢复 IPv6 TUN policy（default dev utun@table354、fwmark 0x162 rule、
  条件 fake-ip6 rule）；修复 watchdog reload 后 IPv6 代理路径丢失。
  新增 `inject-openclash-v6-tun-reload-fix.py`、单测与构建期/rootfs 校验。
- OpenClash 保留官方路由本机代理默认值,新增 ZeroTier 动态传输端口旁路；
  OpenClash/firewall4 重载及 ZeroTier 端口变化后自动重建 IPv4/IPv6 output 规则，
  不修改订阅、覆写或 custom 文件。
- Linux 6.18 的 ath10k/ath11k threaded NAPI 调用改用官方枚举参数，mac80211
  AP 快速发送 helper 收紧为文件内可见，消除对应编译告警。
- kmod 离线归档新增独立 `KMOD-ARCHIVE-SHA256.txt`，补齐压缩包自身校验。
- OpenClash 插件改为跟随官方 `master` 最新版, 不再把插件提交或版本写入
  `.github/ax6-nss-lock.env`。核心源码、feeds 与 Argon 仍使用完整 SHA 锁定。
- `sync-check` 对 OpenClash 改为只报告当前 HEAD, 不因插件版本正常更新而阻断;
  NSS/ath11k/qca 等核心驱动上游更新仍需人工审查后选择性合并。
- `build-AX6-IPQ` 最终 rootfs 验证收紧到 `S19qca-nss-pbuf`, 并检查 pbuf
  脚本必须包含早启动 NSS/WiFi 检测逻辑, 防止旧 `S27` 时序重新混入产物。

## [AX6_NSS_STOCK_20260426145026] — 2026-04-26 (✅ 首个 e2e success)

### 重大变更

- **构建源切换**:`VIKINGYFY/immortalwrt` → `OrdinaryJoys/immortalwrt-nss`
  (本仓 fork,在 viking 之上加了 NSS 启动脚本修复)
- **mac80211 patches 集替换**:从 NSS-deep hack 集(68 个,与 backports-6.18.7
  不兼容)换为 `qosmio/openwrt-ipq main-nss` 分支的 20 个 ath11k patches。NSS
  WiFi 加速通过 `nss_packages` feed 实现,不再依赖 mac80211 patch。
  (commit `3138df48` in nss-fork)

### 新增

- 双变体构建:`stock`(1G+128M)/ `expand`(1G+256M HW-modded),通过
  `workflow_dispatch.inputs.variant` 选择,带 Pre-flight Python 校验
- 完整 `AX6-IPQ/HARDWARE.md` 含实测分区表 + 救机流程
- `AX6-IPQ/files/sbin/nss-check`:13 项健康自检 + cron 监控
- `.github/workflows/lint.yml`:shellcheck + actionlint + yamllint + Kconfig 冲突
- `.github/workflows/sync-check.yml`:每周一探测三个上游 HEAD
- `.github/depends-ubuntu-2204.txt`:固化构建依赖,杜绝 `curl|apt`
- WiFi 极致调优:HE80 + 4×4 MU-MIMO + LDPC + STBC + Beamforming + OBSS PD
  + IRQ 智能绑核

### 修复(本会话累计 25+ 个 commits)

| Commit | 修复 |
|---|---|
| `feb26c7` | pin actions 到真实可达 SHA(之前 3 个被编造)|
| `6c7a3e9` | Pre-flight Python 跨 step `$GITHUB_ENV` 不可见 |
| `81f36b6` | wifi-tune 不强制改 `network=lan` / `encryption=sae-mixed`(破坏多 SSID)|
| `feb26c7` | actions 中 3 个不可达 SHA 修正 |
| `dbea1d8` | 撤销错误的 466MB rootfs(超 NAND 物理大小,会变砖) |
| `6c895b7` | LiBwrt-op→LiBwrt(repo 改名);jlumbroso pin v1.3.1 SHA;feed 显式 branch |

### 安全

- 所有 GitHub Actions 已 pin 到 40-char SHA(防 supply chain)
- Release body 不再含默认密码 `password`
- WiFi country 默认 `US` (FCC 最大功率; 可通过 `/etc/config/ax6_wifi_country` 覆盖为 CN)
- Release artifact 自带 SHA256SUMS-AX6.txt + nss-check 工具

### 关联仓库

| 仓库 | 分支 / commit |
|---|---|
| OrdinaryJoys/immortalwrt-nss | `main` HEAD |
| VIKINGYFY/nss-packages-618 | `NSS-12.5-K6.x` pin `1306d122` (immortalwrt-nss feeds + NSS workflow, verified) |
| VIKINGYFY/nss-packages | `NSS-12.5-K6.x` (monitored in sync-check, same tree as -618) |
| OrdinaryJoys/luci | `master` (NSS workflow luci feed override) |

### 实测产物

- `immortalwrt-qualcommax-ipq807x-redmi_ax6-stock-squashfs-sysupgrade.bin` 50.2 MB
- `immortalwrt-qualcommax-ipq807x-redmi_ax6-stock-squashfs-factory.ubi` 52.1 MB
- `immortalwrt-qualcommax-ipq807x-redmi_ax6-stock-initramfs-uImage.itb` 51.8 MB

---

## [AX6_NSS_*] — 2026-04-19 ~ 2026-04-25 (legacy)

直接基于 VIKINGYFY/immortalwrt 构建,无本仓 NSS 启动脚本修复。
镜像产物只有 `factory.ubi` 和 `sysupgrade.bin`(2 个 asset)。
**已被 AX6_NSS_STOCK_20260426145026 取代**,建议刷新版。

---

[AX6_NSS_STOCK_20260426145026]: https://github.com/OrdinaryJoys/AX6-OpenWRT/releases/tag/AX6_NSS_STOCK_20260426145026
[AX6_NSS_*]: https://github.com/OrdinaryJoys/AX6-OpenWRT/releases?q=AX6_NSS_2026
