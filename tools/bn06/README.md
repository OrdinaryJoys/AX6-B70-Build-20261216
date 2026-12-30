# BN-06 隔离候选

本目录未接入构建。不得把输出直接加入实机镜像或升级备份。须在独立备用设备证实本地控制台、物理救援和回退路径可用，缺少其中一项就保持禁用。

在可写的独立副本中运行以下命令。测试只启动替身，不调用主机账户、网络或服务管理程序。

~~~sh
python3 -IB tools/bn06/test_bn06.py
AX6_TEST_SHELL='busybox ash' python3 -IB tools/bn06/test_bn06.py
python3 -IB tools/bn06/generate.py
~~~

生成器只新建同目录下的 candidate-only，已存在会拒绝覆盖。目录采用 OpenWrt 根文件系统相对路径。未接入 AX6-IPQ/files。回退时弃用独立副本即可，不删除已有配置或登记材料。

## 启动链

* 锁定源码的 package/base-files/files/lib/preinit/80_mount_root 先恢复保留配置，82_config_generate 随后执行。99_10_run_init 在临时网络撤销后清除旧标记，校验持久挂载和账户，成功才在 /dev/.ax6-enrolled 记录当前 boot_id。这里没有等待输入、反复重试或自动重启。
* /etc/rc.common 在加载实际服务脚本前核对启动身份与未完成状态。B84b 文件清单 52 个 S 入口与提取脚本均已核为 rc.common 入口，包括 S12rpcd、S19dropbear、S19wpad、S20network、S50uhttpd。未通过时普通服务及 S10boot 均不能启动。独立 hotplug、其他 procd 入口及覆盖 rc.common 的旧备份仍须检查。
* 保留配置只接受唯一 root、唯一 UID 0、shadow 指向正确且口令字段符合常见 SHA-256/512 crypt 形状。格式检查不能证明口令归属、强度或可用性。不能信任未知备份。仅公钥登录且 root 已锁定、账户异常、其他格式均保留原文件并转物理处理。此类设备不能静默升级到本候选。
* 空配置由 askconsole 启动交互。登记要求活动控制台、明确确认、设备自身 passwd 和写后检查。先持久化待完成目录，口令写入后断电也不会直接放行。正常完成需再次本地启动。登录要求系统 login。取消板级默认账户注入和新无线接口自动开启。其他 B84b 的 uci-defaults 仍可能更改既有网络策略。
* 失钥时保留物理按键或串口 f 对应的 failsafe shell，取消该模式的网络 Dropbear。在断开外部网络的本机控制台恢复，先核实并挂载预期 overlay，再由管理员更换丢失的授权公钥或重设独立口令，保留只允许密钥的 SSH 策略。若处于登记中断状态，仍须完成本地确认。应再次启动并验证新身份成功、旧身份失效。

* 未经确认的恢复包会触发阻断。80_mount_root 会重放 /sysupgrade.tgz 或 /tmp/sysupgrade.tar，S95done 在限制状态下未运行，不能依赖它清理。任一残留即转物理处理，不删除或再次写入口令。此规则也阻断带包自动恢复，不能直接用于保留设置升级。仅接受 /overlay 的可写 UBIFS 和使用 /overlay/upper 的可写 overlay 根，其他挂载形式须单独核认。早期恢复代码在本检查之前执行，无法防护不受信的归档内容。

## 验证边界

测试执行实际生成的 preinit 钩子、rc.common 和登记脚本，替换文件路径、终端证明和系统 passwd。失钥恢复用救援后账户文件模拟，物理按键、UART、实际口令、断电、UBI 挂载及 watchdog 未测试。S10boot 被跳过时需单独证实 procd 仍进入 askconsole、串口与随机源可用、系统不会触发回滚，且 sysupgrade 恢复完成才接受登记。无 UART、定时器重启、任一未登记管理监听、正常密钥用户失联均阻断投用。

fixtures 固定源码 5150a4c38812e8c6273c724a536af604611ce867 的四份 base-files 文件及构建 8355065f 的 99-ax6-wifi-tune，保留原版权声明。mac80211.uc.redacted 源自同锁定树 package/network/config/wifi-scripts/files/lib/wifi/mac80211.uc，原始 SHA256 为 2f793fe6e03789741ba9c6d97ca3e0e774f3ba2bf108036461a39be81fc70b35，导出前已删除默认密钥整行。生成时校验各输入摘要。无生产凭据。

## R7　凭据状态复核

这是尚未接入镜像的独立候选。admit 与 console 现在先检查 passwd、shadow 和已有的 shadow-。只接受 root 所有且属组为 root 的单链接常规文件，账户文件只允许 0400、0444、0600 或 0644，当前与备份口令文件只允许 0400 或 0600。意外的 shadow+、可疑权限、异常身份或重复 UID 0 会阻断流程。检查不调用可选软件包，不更改已有权限，不自动删除备份。严于旧版的规则可能使旧系统无法启动服务，需先保证本地救援能力。初装仍允许格式合法的空口令字段进入物理登记，空口令不能获得服务准入。

新增只读入口 credential-check，仅供已授权管理员在相同的活动本地控制台描述符上运行。它额外要求 Guard secrets、持久存储、账户登记、当前启动标记和未完成状态检查全通过。没有 Guard 时此项拒绝，正常的 admit 和 console 不依赖该可选程序。成功只输出 LOCAL_RECORD_OK，未满足条件输出 CREDENTIAL_HOLD。非本地调用、参数不符或意外退出均不可用作批准。

结果只描述当前账户记录和权限。既有启动标记没有绑定新的密码。改密失败但旧记录完好时，检查仍可能得到 LOCAL_RECORD_OK。不得据此宣称密码已更换、旧会话已吊销、旧凭据已失效或双签恢复已完成。启动标记不是轮换回执。应在受信管理界面独立确认账号提供方的操作结果并验证会话撤销。发现写入失败或存储不足时保持隔离，保留受限现场，通过独立可信救援流程处理。
