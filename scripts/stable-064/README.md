# Monitor 0.6.4 本机维护版

当前工作树同时包含 0.7 迁移。维护版从已有 0.6.3 构建脚本生成独立目录，应用本目录的补丁，然后编译原生组件。不会清理工作树、覆盖现有安装、修改 PF 或重启网关。补丁只应用在临时副本中。

```bash
bash scripts/stable-064/build.sh
```

只生成源码、检查签名路径或进行隔离测试可用下列命令。原生 PF 测试以本地固定输出替身测试命令启动、超时、读取和错误处理，不需要管理员权限。UI 测试隐藏窗口，禁止启动网关。路由对照用内核只读查询，不发送外部流量。

```bash
new="$(bash scripts/stable-064/build.sh --source-only | tail -1)"
old="$(bash scripts/stable-063/build.sh --source-only | tail -1)"
export SDKROOT="$(bash "$new/base/scripts/macos-sdk.sh")"
export MACOSX_DEPLOYMENT_TARGET=13.0
/usr/bin/xcrun clang -O3 -Wall -Wextra -Werror -dynamiclib "$new/base/Sources/route_snapshot.c" -o "$new/CMStatus.dylib"
/usr/bin/python3 -IB "$new/routing_bench.py"
/usr/bin/python3 -IB "$new/pfbench.py"
/usr/bin/python3 -IB "$new/base/tests/run_gateway_pressure.py" "$new/base/Sources" --busy
mkdir "$new/old"
ln -s "$old" "$new/old/base"
bash "$new/uibench.sh" "$new/old"
"$new/ui063/benchmark"
"$new/ui064/benchmark"
```

## 性能与保护范围

- 控制台流量采样仍为每秒两次。图表仅在仪表盘可见且显示内容改变时刷新。安全状态、异常提示与手动断网命令独立处理。
- 仅控制台交接时使用 `--existing-console`。现有网关不可用时交接失败，禁止从这条路径新建或授权网关。常规启动路径保持不变。
- 网关 TUN 核验和 Rust 必检组件的 IPv4 目标使用 RTM_GET。Rust 以 getifaddrs 检查接口状态和精确地址。默认路由与非 IPv4 仍用原命令。保留定时主动复核，路由事件通知不能替代有效期检查。
- PF 的三条只读命令保留原频率、签名比对和有效期。Apple 将 [PF 内核结构](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/net/pfvar.h) 标为私有。本版本用固定命令和 posix_spawn 管理读操作，限制子进程继承的文件描述符、输出大小与时间。启动失败、异常退出、规则变化或样本过期均保持阻断。没有共享或缓存放行结果。
- 第一次单纯超时仅在上次证据仍有效时暂停转发。PF 复查上限为剩余有效期与 650 毫秒中的较短者。TUN、路径、VPN 或进程身份明确失效时立即阻断。临时副本的故障注入不能替代用户机器的管理员自检。
- 仅从 0.6.3 交接控制台时，旧常驻进程维持原网络保护。新版后台通过下一次完整网关启动和自检生效。
