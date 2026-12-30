# REV-02 · B84b 当前源的宿主回归子集

`contract.json` 将检查绑定到 5150a4c3 和 SSDK 34、DP 11、DRV 35、clients 30 的 Makefile、补丁清单、运行器及相关 C 文件。当前门在 prepare 后读取构建路径，检查前后均须匹配。更换版本时须独立审查变化及新的准备产物，不在运行时生成基准。

```sh
python3 -B tools/rev02/test_check.py
python3 -B tools/rev02/check.py --source-root openwrt \
  --prepared openwrt/build_dir/target-aarch64_cortex-a53_musl/linux-qualcommax_ipq807x \
  --output core-flow-evidence/rev02 --cc clang --sanitize
```

输出目录须不存在。检查 `REV02.json`、各宿主程序的 `RESULTS.json`、编译和运行 stderr 以及 `commands/records.json`。缺失树、多个同包目录、偏移反向补丁、错误返回码或未命中预期负控会拒绝通过。未指定 `--sanitize` 的开发运行显式标为未覆盖。

|原条件|本次处理|剩余边界|
|---|---|---|
|冻结的 MDIO platform41|当前 DP019、SSDK044–047 五个执行套件。反向撤销对应补丁产生旧故障对照，当前文件直接参与提取|外部交换机、共享 PHY 操作、平台和探测资源完整生命周期仍待重建|
|冻结的 DRV29 链|当前 DRV 实际序列与 PPE 函数、当前镜像命令、clients 027 后的 tunip 独立套件。旧聚合夹具只为链接使用反向得到的旧 tunip ABI，验证镜像命令文件与当前树逐字节相等|完整 DRV、内核 sysctl、所有前缀和运行时 ABI 仍未签收|
|手动 SSH、诊断内核|普通 stock 要求 SSH 关闭，诊断产物只随诊断输入生成|保留操作边界|
|上传 Release 与清理历史版本|继续显式禁用|不赋写权限|
|tools|仅 tools_only 独立作业，普通固件不执行|未运行交叉编译|
|PHY37|仅手动 phy_host_only 的 GCC11 历史子集|当前 PHY 节点用例不替代 GCC11 及完整 PHY 操作验证|

两项历史冻结门的禁用和阻塞原因均保留。当前门仅证明指定宿主用例及负控，不能签发固件、实机、硬件加速或发布结论。
