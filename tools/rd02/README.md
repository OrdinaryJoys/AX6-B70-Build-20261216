# RD-02　AX6 stock 离线窗口清单

此候选只处理本地文件和 JSON。它不会运行窗口脚本、发起网络请求、读取私钥、解包配置或改写原脚本。未来接入时会逐块读取指定的副本以校验摘要。历史复核模式只读四份元数据。本次测试用合成文件，未接入任何设备流程。

## 接入点与区别

- 历史 `run_b84b_window.sh` 第 8–40、58–93 行用分散常量比对并原地替换分区摘要。第 125–128 行发现新版本不符只告警。旧 `apply_g02_pins.py` 第 6–12 行采用覆盖式字典，第 44–61 行改写检查与测试。候选按对象校验，任何阶段都不改原始证据或测试。
- 预检脚本第 11–21 行和验签脚本第 17–21 行中存在硬编码。单纯设置同名环境变量不能替换它们。未来只能在受审副本中将常量读取改为消费对应阶段返回的 `pins` 对象，并检查返回码与键集合。不要用 `eval` 或 `source` 加载 JSON，不允许失败后改回默认值。
- 预检、D-01、首次新启动、业务复核严格分离。原 `b83-postflash-health.sh` 中的 `OLD_BOOT` 一直指旧启动。新启动由独立观测绑定，后续业务复核同时检查首次值和当次值。新版本不符立即拒绝。

## 本地运行

Python 3.9+ 标准库，Linux 或 macOS，输入路径所有层级均须为真实目录或文件。测试需本目录可写和约 103 MiB 临时空间。以下命令均只运行本目录内工具。

```sh
python3 -B -m unittest -v test_rd02
python3 -B rd02.py issue BUNDLE PLAN_JSON PLAN_SHA256 READONLY_MANIFEST
python3 -B rd02.py verify BUNDLE READONLY_MANIFEST MANIFEST_SHA256 WINDOW preflight PRE_JSON
python3 -B rd02.py verify BUNDLE READONLY_MANIFEST MANIFEST_SHA256 WINDOW d01 D01_JSON --previous-sha PRE_RECEIPT_SHA256
python3 -B rd02.py verify BUNDLE READONLY_MANIFEST MANIFEST_SHA256 WINDOW boot BOOT_JSON --previous-sha D01_RECEIPT_SHA256
python3 -B rd02.py verify BUNDLE READONLY_MANIFEST MANIFEST_SHA256 WINDOW health HEALTH_JSON --previous-sha BOOT_RECEIPT_SHA256
python3 -B rd02.py history HISTORICAL_WINDOW
```

`issue` 校验独立钉住的计划文件原始字节，生成 0400 清单，拒绝覆盖既有路径，返回清单摘要。清单发布需要硬链接与目录 fsync 支持。下游只使用这份清单、外部保存的清单摘要、匹配的本地对象和各阶段实际观测。每阶段重新核验所有对象。返回 0 时把标准输出完整保存成独立的只读回执，SHA-256 覆盖结尾换行。不要用会吞掉末尾换行的 Shell 命令替换保存回执。后一步从独立台账传递该回执摘要。错误返回 1 或参数错误 2，严禁继续。历史模式成功解析也返回 3，无可用固定值。

## 输入契约

可运行范例见 `test_rd02.py` 的 `fixture()`、`setUp()` 和 `test_four_consumers()`。计划、观测为严格 JSON 对象。所有字段必填，不接受任意层级重复键、额外字段、空值或类型替换。摘要均为小写十六进制 SHA-256，启动标识用完整标准 UUID。

| 计划字段 | 来源与含义 |
|---|---|
| `window`、`tag`、`opens`、`expires` | 独立窗口编号、文件日期标签 YYYYMMDD 可加单个小写后缀、UTC 起止时间 YYYY-MM-DDTHH:MM:SSZ。备份时间必须位于窗口内，结束时刻不含在有效范围内 |
| `old_boot`、`old_rev`、`kernel`、`target_rev` | 备份源的启动、固件版本、内核版本和独立的目标固件版本。此版仅适用前后版本不同的 stock 更新 |
| `image_sha`、`rollback_sha`、`webproven_sha` | 同一准备目录中已按角色固定命名的 image.bin、rollback.bin、webproven.bin |
| `signer_fp`、`signer_sha` | 受信渠道提供的 16 位小写十六进制签名者指纹和对应公钥文件摘要，仅元数据 |
| `previous_partitions` | 上次可信的 mtd0 到 mtd13 映射。除 mtd12 外逐编号复核，允许不同分区内容相同 |
| `mtd_before`、`mtd_after`、`overlay_sha`、`config_sha` | 独立记录的采集前后分区摘要及两类归档摘要；分区值必须与本窗两份元数据及 107216896 字节原始副本一致 |
| `rootfs` | 目标构建输出的 RCCOMMON、OPENCLASH、DNSMASQ、CUSTOM_FW 四项摘要，需与 `rootfs-pins/` 下 `rd02.ROOT` 指定的四条相对路径逐一符合 |

准备目录另含原格式 `SUMMARY.txt`、`device-mtd-sha256.txt`、`mtd12-rootfs-<tag>.bin`、`overlay-upper-<tag>.tar.gz`、`config-backup-<tag>.tar.gz`。归档按实际字节校验，未验证内部内容。测试使用无业务数据的替身。旧窗口不得复制为新窗口。

每份观测严格包含 `window`、`manifest_sha`、`stage`、`observed`。由独立采集器提供实测值，不从清单反填。各阶段的 `observed` 字段及输出如下。

| 阶段 | 观测字段 | 受检副本使用的固定值 |
|---|---|---|
| preflight | boot、revision、live_mtd12 | EXPECT_B65_BOOT、EXPECT_B65_REV、B83_REV、EXPECT_SHA、MTD12_SHA、ROLLBACK_SHA、WEBPROVEN_SHA |
| d01 | boot、revision、remote_image、signer_sha、signer_fp | EXPECT_IMAGE_SHA、EXPECT_KEY_SHA、EXPECT_KEY_FP |
| boot | new_boot、revision | OLD_BOOT、NEW_BOOT、EXPECT_REV |
| health | new_boot、current_boot、revision、rootfs、signer_sha、signer_fp | boot 字段加四个 EXPECT_ 文件摘要和两个 EXPECT_KEY_ 字段 |

## 验证边界

外部独立摘要与阶段回执只能约束输入一致性。此工具没有签发权限，不能证明输入来源真实、写入者已静默、镜像已验签、归档可恢复、已获设备操作授权或业务健康。它允许在同一有效窗口内重复做离线检查。回执无数字签名，不能作为一次性操作许可。窗口排他锁、重复执行防护、授权和未知状态的恢复决策必须由外层控制。写后状态未知时不生成新启动观测，不继续或自动重试。失败时保留旧清单与所有原件，另起窗口采集并审核。
