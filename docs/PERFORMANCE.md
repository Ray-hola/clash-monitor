# 性能与连接稳定性验证

本文保留 0.5.10 的基准与当时的健康策略。0.5.11 的连接池、整轮预算和验证结果见 [健康检查与恢复验证](HEALTH-RECOVERY.md)。

本轮基线为 Git 提交 2051070，优化版为 0.5.10。测试环境为 Apple Silicon / macOS、Python 3.9.6。每种场景运行 7 组，以下数据为中位数。全部代理组和 YAML 均为程序生成的测试数据，没有使用或记录真实节点配置。

| 测试场景 | 优化前 | 优化后 | 单项提升 |
| --- | ---: | ---: | ---: |
| shared_proxy_graph_37_nodes | 386.097 ms | 0.042231 ms | 9,143 倍 |
| shared_proxy_graph_41_nodes | 1638.108 ms | 0.048026 ms | 34,109 倍 |
| 未变化监听配置的重复解析 | 82.770 ms | 0.018177 ms | 4,554 倍 |
| 简单代理组校验 | 0.002283 ms | 0.002383 ms | 微秒级，优化后约多 0.1 微秒 |

共享代理组的旧逻辑反复检查所有路径，成本随层数指数增长。Python 与 Rust 现在在一次检查内记住已验证的节点，所有可达节点和边仍会检查。Rust 的原有 32 层限制也保留，缓存子树无法绕过深度限制。该场景超过一万倍的提升属于代理图校验，不能代表整个应用、真实网络延迟或下载速度的提升。

自 0.5.27 起，网关每次检查完整配置的 SHA-256 摘要，按摘要复用解析出的端口、监听地址、类型和代理名称。缓存不保存配置正文和代理安全结论。每次仍查询内核、验证所有可达分支并核对当前代理链。文件设备、inode、大小、修改时间和变更时间用于发现并发写入。仅元数据变化且内容一致时，原有连接与有效期保持不变。若重写与查询重叠，网关在原时限内复核内容和实时代理链。Rust 必检端保留文件事件监视，文件变化时重新读取并比对完整配置摘要。内容不一致、读取失败或无法取得稳定结果时拒绝放行。

16 MiB 本地回环转发基准中，基线约 473.6 MiB/s，优化后约 485.8 MiB/s。两种规模的转发结果可见原始 JSON。此测量交替运行基线与优化版，并逐块核对全部字节；操作系统缓冲、调度和温度会影响结果，不能据此保证真实互联网吞吐提升。

## 减少不必要的断联

- 代理 CONNECT 与 TLS 已通过、仅 HTTPS 响应超时的情况，现在与 TLS 握手超时一样执行有界重试，避免一次慢响应立即关闭所有连接。
- 重试不刷新旧健康结果。原有代理健康租约 9 秒、TUN 租约 2 秒、VPN 租约 45 秒，以及连续两次新检测成功才恢复的条件均保留。
- TUN、专用入口、VPN 必检失败，证书错误、非成功 HTTP 状态和手动阻断仍按原条件处理。
- 出口核验的专用客户端为常规 Clash 入口提供 4 秒连接时限和 8 秒请求时限，内置 Mihomo 保留原有预算。总核验上限仍为 20 秒、VPN 结果有效期仍为 45 秒。
- Mullvad 查询失败时可使用检测页已有的 Claude Cloudflare trace，再回退 IPinfo。每个有效结果仍校验公网 IP、已知国家与国内出口拒绝规则；未知结果和重复字段拒绝放行。
- 已过期结果不能因缓存重新生效。配置更换、循环代理、非当前选择分支中的 DIRECT，以及过深路径仍会失败。

## 复现

```sh
python3 -B scripts/benchmark-gateway.py --baseline-ref 2051070 --depth 18
python3 -B scripts/benchmark-gateway.py --baseline-ref 2051070 --depth 20
python3 -B -m unittest discover -s tests -p 'test_*.py'
SDKROOT="$(xcrun --sdk macosx --show-sdk-path)" MACOSX_DEPLOYMENT_TARGET=13.0 cargo test --release --locked --offline --manifest-path checks-rs/Cargo.toml
node tests/test_checks_frontend.cjs
```

Python 集成测试依赖先构建的 checks-rs/target/release/cfc-checks。SDKROOT 应与本机编译器匹配，本机验证使用 macOS 26.5 SDK。原始结果保存在 benchmarks/gateway-depth18.json 与 benchmarks/gateway-depth20.json。
