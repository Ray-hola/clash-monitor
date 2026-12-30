# Claude Monitor 0.7.0 M-1 架构裁决书

**状态**：M-1 架构冻结（工程实施基线）  
**基线版本**：[v0.6.2 · 181a057](https://github.com/Ray-hola/clash-monitor/tree/v0.6.2) · 承接 [Claude Monitor 0.7 迁移方案](CLAUDE-MONITOR-0.7-MIGRATION.md)  
**适用范围**：覆盖 M-1 至 M5 全部 10 条架构主线的接口契约、安全边界、离线构建约束、合规清单与准入验收标准。本文档中标记为 0.7.0 新增路径的文件（如 `gateway-rs/`、`cm-helper`、`Sources/ProxyView.swift`）为待实现契约；既有 0.6.2 运行时行为与单元测试在对应迁移阶段验收前保持 100% 不变。

---

## 0. 跨主题统一工程裁决（Canonical Decisions）

为消除 10 条并行设计线在命名、端口、文件格式与边界上的任何歧义，以下全局裁决在 0.7.0 整个工程周期内具最高优先级：

| 裁决项 | 唯一规范（Canonical） | 统一理由与边界说明 |
| --- | --- | --- |
| **默认代理模式** | `external_tun`（外部 Clash Verge Rev · TUN）维持默认；`builtin_app_only`（内置 Mihomo · 应用专用）以**实验性 opt-in** 交付 | 严禁按文件/目录存在性隐式切换模式；老用户永不自动迁移；内置模式须通过第 1 节 Gate 2 后方可讨论成为新装默认 |
| **应用包内可执行路径** | `Clash Monitor.app/Contents/MacOS/{ClashForClaude,cfc-gateway,cfc-checks,cm-helper,cfc-cli}`、`Contents/Helpers/mihomo`、`Contents/Frameworks/CMStatus.dylib` | `mihomo` 置于 `Contents/Helpers/` 满足 Apple TN2206 嵌套代码签名规范（保证 `codesign --verify --deep --strict` 通过）；许可与源码说明置于 `Contents/Resources/Mihomo/` |
| **控制平面通道** | `ClashForClaude` ↔ `console-v2.sock` ↔ `cfc-gateway` ↔ 一次性 rendezvous `helper.sock` ↔ `cm-helper` ↔ `work/core.sock` ↔ `mihomo (nobody)`；保留浏览器扩展 `ProxyPanel` 经零 Python `cfc-cli --proxy-panel` ↔ 受限 `proxy-panel.sock` ↔ `cfc-gateway` | 彻底废除无对端鉴权的 `/var/run/.../control.sock` 与 `Sources/proxy_panel.py`；共享 `guard.lock` 防止 0.6.2 (`console-v1.sock`) 与 0.7.0 (`console-v2.sock`) 双网关并发；`console-v2.sock`/`helper.sock`/`work/core.sock` 保持 100% 拒绝 `gid == 60000+uid` |
| **数据平面端口** | Listener 1A `127.0.0.1:<app_port>`（持久化，PF 锁死 `group 60000+uid`）；Listener 1B `127.0.0.1:<internal_port>`（内存临时端口，Basic Auth + 白名单）；上游互斥 `7893`（外部） / `17893`（内置，256-bit 会话认证） | 100% 兼容 0.6.2 受管进程无凭据代理协议与崩溃恢复；关闭同 UID 进程蹭用 `<app_port>` 与 `17893` 的漏洞 |
| **统一单调时钟** | 跨 `cfc-gateway` 与 `cm-helper` 一律使用 `libc::clock_gettime(libc::CLOCK_MONOTONIC)`，内部以精确整数纳秒 `u64`（`MonotonicNs`）表示 | `CLOCK_MONOTONIC` 在 macOS 睡眠期间递增（不同于暂停计时的 `std::time::Instant` / `CLOCK_UPTIME_RAW`），保证唤醒后租约立即过期并消除 IEEE-754 `f64` 边界漂移 |
| **配置摘要与 Pin 文件** | 统一 **Config Digest V2**（递归 UTF-8 键排序紧凑 JSON + 域分离 SHA-256）；外部 Pin：`fallback-v2.sha256`，内置 Pin：`managed-fallback-v2.sha256`（均 `0o600`、`O_NOFOLLOW`、68 字节 `v2:<64hex>\n`） | 外部与内置信任 Pin 严格物理隔离；仅支持从 `fallback-v1.sha256` 单向 fail-closed 升级，绝不静默自学习或降级回退 |
| **消息与配置体量上限** | 外部 `clash-verge.yaml` `<= 2 MiB`；`console-v2.sock` 常规命令 `<= 8 KiB`、`proxy.import_preview` 单行 `<= 768 KiB`（解码原始体 `<= 512 KiB`）；`cm-helper` `ApplyConfig` 规范 JSON 字节 `<= 512 KiB`（帧硬上限 `<= 1 MiB`） | 预分配前即拒绝超限帧；禁止向 root 助手传递任何用户可写文件系统路径 |
| **单节点测速限流** | 叶子节点专用 `/proxies/<leaf>/delay`，仅使用服务端固定 `TEST_URLS`（`timeout=3500ms`、外层 `4s`、`expected=204`），`1` 路并发 + 单节点 `3s` 冷却 | 测速结果仅用于 UI 参考，绝不授予或延长任何放行租约 |
| **离线构建与 Zero-YAML Root TCB** | M1/M2 严格使用 `checks-rs/Cargo.lock` 已离线缓存的 crate（`--offline --locked`），用 `BudgetedCanonicalSeed` 加固 `serde_yaml 0.9.34`；M2b 离线引入 `#![forbid(unsafe_code)]` 的 `saphyr-parser` 替换 `serde_yaml`；`cm-helper` 永不链接任何 YAML 解析器（纯 `serde_json` + `sha2`） | 零外网依赖、零运行时 Python/Ruby/lsof、零 root 侧 YAML 解析面 |

### 目标架构与信任边界总览

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│ 用户态（uid:staff，非特权）                                                   │
│                                                                              │
│  SwiftUI Console (ClashForClaude)                                            │
│        │  ~/Library/Application Support/ClashForClaude/console-v2.sock       │
│        │  (0600, 双向 getpeereid + LOCAL_PEERTOKEN + 路径 + 签名, NDJSON v2) │
│        ▼                                                                     │
│  Rust 常驻网关 (cfc-gateway) ◄── guard.lock (flock 独占，与 0.6.2 互斥)       │
│   ├─ 纯策略机 PolicyState (整数 ns, 0 I/O)                                   │
│   ├─ Listener 1A: 127.0.0.1:<app_port>  ◄── 受管应用 (gid = 60000+uid)       │
│   │   (PF 锁死仅允许 60000+uid；外部透明 L4 / 内置 CONNECT+SOCKS5 RFC1929)   │
│   ├─ Listener 1B: 127.0.0.1:<internal_port> ◄── cfc-checks / 内部诊断        │
│   │   (Basic Auth + 作用域白名单 + CONNECT:443, 独立 pending 上限 32)         │
│   └─ 一次性 rendezvous helper.sock (accept 后即 unlink+rmdir)                │
└───────────────────────────────────────┬──────────────────────────────────────┘
                                        │ 双向审验 + 定长二进制帧 RPC / 心跳
┌───────────────────────────────────────▼──────────────────────────────────────┐
│ Root 保护边界（euid=0，会话级，无 LaunchDaemon，零 Python/Ruby/YAML/lsof）    │
│                                                                              │
│  cm-helper (静态链接 Sources/status.c，含 cm_owns_listener / audit 鉴权)     │
│   ├─ 750ms 独立 Audit Actor：PF 锚点核验 + 进程身份审计 + 监听归属核验        │
│   ├─ 独立闭世界 JSON 校验器：接收配置字节流，合成 config.json + 256b 凭据     │
│   └─ /private/var/run/clash-monitor-<uid>/ (0750 root:nobody, uid 不可访问)  │
│       ├─ bin/mihomo      (0550 root:nobody, 启动前按编译期 SHA-256 校验)      │
│       ├─ cfg/config.json (0440 root:nobody, mode:global, tun:false, 仅 JSON) │
│       └─ work/core.sock  (0700 nobody:nobody, 仅 root Helper 经此控制内核)   │
└───────────────────────────────────────┬──────────────────────────────────────┘
                                        │ setsid + setgroups([nobody]) + RLIMIT_CORE=0
┌───────────────────────────────────────▼──────────────────────────────────────┐
│ 低权限代理数据面（nobody:nobody = 4294967294:4294967294）                    │
│  内置 Mihomo：127.0.0.1:17893 (type:mixed, udp:false, 256b auth, PF user fence)
│  ── 或互斥切换 ── 外部 Clash Verge Rev：utunN + 127.0.0.1:7893               │
└──────────────────────────────────────────────────────────────────────────────┘
```

---

## 1. DNS / 系统代理流量实测矩阵与诚实能力表

### 1.1 基于现有代码的真实隔离缺口

直接核查 [Sources/firewall.py](../Sources/firewall.py)、[Sources/claude_cli.py](../Sources/claude_cli.py)、[checks-rs/src/vpn.rs](../checks-rs/src/vpn.rs)、[Sources/leak_monitor.py](../Sources/leak_monitor.py)、[Sources/managed_mihomo.py](../Sources/managed_mihomo.py) 与 [NETWORK-ISOLATION-AUDIT.md](NETWORK-ISOLATION-AUDIT.md)，确认以下客观事实：

1. **PF `group <gid>` 协议边界**：`Sources/firewall.py:34` 仅对 `proto { tcp udp } ... group <gid>` 生效（符合 Darwin `pf.conf(5)` 规范——仅 TCP/UDP 包可关联用户/组，其他协议会忽略 `group` 参数）。因此 PF **无法**拦截：
   - 受管应用经 `AF_UNIX`/Mach IPC 委托给系统守护进程 `mDNSResponder` 发出的 DNS 解析；
   - TLS 校验或 `codesign` 委托给 `trustd` 发出的 OCSP/CRL/AIA 查询；
   - 非特权 `SOCK_DGRAM` ICMPv4/ICMPv6 报文。
2. **应用层 DNS 约束不均**：`Sources/firewall.py:231-232` 对受保护 Chrome 传入 `--host-resolver-rules=MAP * ~NOTFOUND`，但对 Claude Desktop（Electron）未传该参数；`Sources/claude_cli.py` 仅通过 `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` 与 `NO_PROXY=""` 引导 Claude Code CLI。注释中“PF 独立阻断 DNS”仅对进程直连的 UDP/TCP 53 有效，**不覆盖** `mDNSResponder`/`trustd` 侧信道。
3. **现有运行时探测盲区**：`checks-rs/src/vpn.rs` 的 `scoped_dns()` 仅验证代理链路上的 DoH 可用性，`Sources/leak_monitor.py` 与 `checks-rs/src/resolver.rs` 仅经网关抽样 4 个 URL，两者均**无法发现**物理网卡 `en*` 上的 `mDNSResponder`/`trustd`/ICMP 泄漏。
4. **内置 Mihomo 引导解析隐患**：`Sources/managed_mihomo.py:117` 硬编码 `proxy-server-nameserver: ['https://1.1.1.1/dns-query', 'https://1.0.0.1/dns-query']` 直走 `en0`，在无 TUN 且 `1.1.1.1:443` 不可达时必须实测其 fail-closed 行为而非静默回落 `/etc/resolv.conf`。
5. **外部 TUN 模式同样存在真实边界（不作虚假“零泄漏”承诺）**：外部 TUN（`tun.enable=true, auto-route=true`）在宿主机 IP 路由层捕获系统进程流量，但 M-1 仍须实测并如实披露三类边缘场景：(a) `mDNSResponder` 绑定到被 TUN 路由排除的局域网 RFC1918 DHCP DNS（`en0`）；(b) TUN 仅路由 IPv4 时的 IPv6 DNS/ICMP 逃逸；(c) Clash Verge 宿主机运行在 `Rule` 模式时（尽管受管专用组钉死在 `127.0.0.1:7893`），`verge-mihomo` 可能将 `trustd`/Apple OCSP 或境内 CDN 按规则 `DIRECT` 放出 `en0`。

### 1.2 两阶段、三流关联、非破坏性抓取协议

- **执行分阶段**：
  - **Phase 1（合成验证 T0–T4、T6、T7）**：扩展 [scripts/audit-network-scope.py](../scripts/audit-network-scope.py)，使用未占用的独立测试 GID `62000 + uid`（启动前校验不在 `grp.getgrgid` 与 `ps -axo gid=,rgid=` 中）和临时 PF 锚点 `com.apple/clashforclaude-m1-<uid>-<pid>`（规则结构与生产完全一致）；子进程经 `/bin/launchctl asuser <uid>` + 不可逆 `drop_identity(account, 62000+uid)` 清除附加组后执行；`finally:` 无条件清除临时锚点并比对生产环境哈希不变式。禁止修改 `/Applications`、`~/Applications`、`~/Library/Application Support/ClashForClaude` 或任何 macOS Keychain。
  - **Phase 2（真实应用与模式切换 T5a–T5c）**：必须在独立测试 Mac 或洁净维护环境执行，严禁在正在使用的工作机上执行断网或模式切换实验。
- **三流同步捕获**：
  1. **Stream 1 — Apple PKTAP Pcap-ng（权威线速证据）**：
     ```sh
     /usr/sbin/tcpdump -i pktap,all --apple-pcapng -k INPSDF -U -n -s 0 \
       -w /private/tmp/cm-m1-<run_id>/capture.pcapng \
       '(port 53 or port 853 or port 5353 or port 80 or port 443 or icmp or icmp6 or udp)'
     ```
     离线采用 `-r capture.pcapng -k A -nn -tt` 配合 5 组 `-Q` 过滤切片：(a) 直接进程 `pid=<probe_pid> or pid=<child_pid>`；(b) 内核委托 `epid=<probe_pid> or eproc=<app_name>`；(c) `mDNSResponder` 的 `if=en and dir=out` vs `if=utun and dir=out`；(d) `trustd` 的 `if=en and dir=out` vs `if=utun and dir=out`；(e) `(proc=mihomo or proc=verge-mihomo) and if=en and dir=out`。由于 macOS 在合并请求或旧套接字上未必填充 `SO_DELEGATED` (`epid`)，**必须**用每次运行唯一的 canary QNAME / HTTP Host / TLS SNI 在全部 `mDNSResponder`/`trustd` 报文中交叉检索。
  2. **Stream 2 — macOS Unified Logging（客户端 PID 佐证）**：
     ```sh
     /usr/bin/log stream --style ndjson --level debug \
       --predicate '(process == "mDNSResponder" OR process == "trustd")' \
       > /private/tmp/cm-m1-<run_id>/unified.ndjson
     ```
     仅作为时间戳、客户端 PID 与事件计数佐证（默认 `<private>` 脱敏，绝不单独作为结论依据，也不修改生产机系统 `log config`）。
  3. **Stream 3 — 路由与环境不变式快照**：每个测试单元前后只读采集 `pfctl -s info`、`pfctl -sr`、`pfctl -a com.apple/clashforclaude-<uid> -sr`、`scutil --dns`、`scutil --proxy`、`ifconfig -a`、`route -n get default`、`route -n get 1.1.1.1`、`route -n get 192.0.2.1`、`route -n get -inet6 2606:4700:4700::1111` 及 `cm_peers()` 快照，要求前后 SHA-256 逐字节一致（`env_drift == false`）。

### 1.3 测试矩阵（T0–T7）

| 用例 | 测试目标 | 执行设计（零公网暴露 / 零 Keychain 污染） | 关键判定 |
| --- | --- | --- | --- |
| **T0** | 非受保护基线正对照 | 使用普通 `pw_gid` 依次触发直连 UDP/53、`mDNSResponder` canary、`trustd` OCSP、ICMP 回环 + `TTL=1` | 4 类向量均须捕获 `>= 1` 条线速报文；若 `.invalid` 被本机短路则回退 `.example`；任一缺失即判 `HARNESS_INVALID`（空抓包永不算通过） |
| **T1** | 直接 TCP/UDP 强制拦截 | 在 `test_gid = 62000+uid` 下（网关 UP 与 DOWN 两种状态）发起 IPv4/IPv6 TCP/443、UDP/53、UDP/443 QUIC、UDP/5353 mDNS、WebRTC STUN 及回环绕过 `127.0.0.1:7893` / `17893`；检查子进程 GID 继承与提权逃逸 | Mode A 与 Mode B 均须 **0 逃逸报文**，100% 子进程继承 GID |
| **T2** | 合成 `mDNSResponder` IPC | `T2a` POSIX `getaddrinfo`、`T2b` `CFHost`/`nw_connection`、`T2c` `dns-sd -G v4v6`、`T2d` IPv6 AAAA（唯一 canary QNAME） | 精确计量 `en*` 与 `utun*` 出站 canary 数量及 `epid` 归因 |
| **T3** | 合成 `trustd` OCSP/CRL | 临时测试 CA + 叶子证书，仅在进程内调用 `SecTrustSetAnchorCertificates` + `SecTrustSetNetworkFetchAllowed(true)`：`T3a` IP 字面量 `http://192.0.2.53:80/ocsp`、`T3b` canary 域名 OCSP、`T3c` `codesign --verify --strict` | 零 Keychain 写入；分别计量目标 TLS 证书 CA 查询与 `codesign` 引发的 Apple OCSP 查询 |
| **T4** | 非特权 ICMPv4/v6 | `SOCK_DGRAM` ICMP：`T4a` 回环 `127.0.0.1`/`::1`；`T4b` RFC 5737 `192.0.2.1`（`IP_TTL=1`）与 RFC 3849 `2001:db8::1`（`IPV6_UNICAST_HOPS=1`） | 证明内核选路接口（`en0` vs `utunN`）且零报文触达公网 |
| **T5** | 真实应用实测（独立测试机） | `T5a` 受保护 Chrome、`T5b` Claude Desktop、`T5c` Claude Code CLI；Mode A 与 Mode B 各至少 3 轮「冷启动 + 活跃会话 + 60s 静默」 | 完整枚举 `en*`/`utun*` 上的每个 `mDNSResponder` QNAME、`trustd` 目标类别及 ICMP 帧 |
| **T6** | 内置 Mihomo 引导与离线验证 | `T6a` 纯 IP 节点；`T6b` 域名节点 + 显式 DoH `proxy-server-nameserver`；`T6c` 黑洞引导解析 `192.0.2.53` fail-closed；`T6d` 零 Geo DB / provider 后台下载 | `T6a` 在 `en*` 必须 0 DNS 包；`T6b` 仅经显式引导解析器查代理节点自身域名、0 业务域名；`T6c` 0 回退 `/etc/resolv.conf` UDP/53；`T6d` 0 后台下载 |
| **T7** | 宿主机非干扰与撤销 | `test_gid` 之外运行无关对照应用，期间执行网关撤销与临时锚点退出/强杀 | 对照应用 0 断联、系统代理/DNS/默认路由 0 变更、临时锚点 100% 自动清理 |

### 1.4 五态诚实能力矩阵（10 个维度）

状态枚举固定为 5 种，UI、文档与 JSON 产物必须完全一致，严禁使用“零泄漏”模糊措辞：
- `ENFORCED_KERNEL`：内核级强制阻断/隔离
- `ROUTED_HOST_TUN`：由宿主机 TUN 路由表接管（标注 `*` 者受限于局域网排除路由、IPv6 或 Verge Rule 模式配置）
- `APP_CONVENTIONS_ONLY`：依赖应用自身参数或环境变量约定（须经实测验证）
- `EXPLICIT_BOOTSTRAP_DEPENDENCY`：显式声明且受控的启动引导依赖
- `UNCOVERED_KNOWN_BOUNDARY`：已知不覆盖边界，须向用户如实披露

| # | 能力维度 | Mode A：内置 Mihomo · 应用专用（无 TUN） | Mode B：外部 Clash Verge Rev · TUN |
| --- | --- | --- | --- |
| 1 | 受管进程直接 IPv4/IPv6 TCP | `ENFORCED_KERNEL` | `ENFORCED_KERNEL` |
| 2 | 受管进程直接 IPv4/IPv6 UDP（含 UDP/53、QUIC、STUN、直连 mDNS） | `ENFORCED_KERNEL` | `ENFORCED_KERNEL` |
| 3 | 经网关 `CONNECT` 的业务 HTTP/HTTPS/WS（远程代理解析） | `ENFORCED_KERNEL` + `APP_CONVENTIONS_ONLY` | `ENFORCED_KERNEL` + `ROUTED_HOST_TUN` |
| 4 | `mDNSResponder` IPC — 受保护 Chrome（`--host-resolver-rules`） | `APP_CONVENTIONS_ONLY`（以 T5a 实测为准） | `ROUTED_HOST_TUN*`（受 LAN scoped DNS / IPv6 影响） |
| 5 | `mDNSResponder` IPC — Claude Desktop 与 Claude Code CLI | `UNCOVERED_KNOWN_BOUNDARY`（以 T2/T5b/T5c 实测为准） | `ROUTED_HOST_TUN*`（受 LAN scoped DNS / IPv6 / Verge 规则影响） |
| 6 | `trustd` OCSP/CRL/AIA 与 `codesign` 校验 | `UNCOVERED_KNOWN_BOUNDARY`（以 T3/T5 实测为准） | `ROUTED_HOST_TUN*`（受 Verge `Rule` 模式 `DIRECT` 影响） |
| 7 | IPv4/IPv6 ICMP 及其他非 TCP/UDP 协议 | `UNCOVERED_KNOWN_BOUNDARY`（永久诚实分类，无 Developer ID `NEFilterDataProvider` 不可标通过） | 路由 IPv4 为 `ROUTED_HOST_TUN`；回环与未路由 IPv6 为 `UNCOVERED_KNOWN_BOUNDARY` |
| 8 | 代理节点引导 DNS 与节点隧道拨号 | `EXPLICIT_BOOTSTRAP_DEPENDENCY`（T6a IP 节点=0 DNS；T6b 仅显式 DoH 查节点域名；T6c 不可达即 fail-closed） | 由外部 Clash Verge 独立管理 |
| 9 | 宿主机无关应用与系统路由/系统代理非干扰 | `ENFORCED_KERNEL` 非干扰（T7 验证） | 宿主机全局 TUN 影响全部应用 |
| 10 | App → Gateway → Mihomo 本机端口访问控制 | `ENFORCED_KERNEL` PF + 三层 ACL（第 2 节） | `ENFORCED_KERNEL` PF + Verge 专用入口核验 |

### 1.5 脱敏产物与两级发布准入门槛

- **脱敏产物路径**：`docs/benchmarks/m1-dns-isolation-0.7.0.json`（顶级键：`schema_version`、`run_id`、`macos_version`、`macos_build`、`mode`、`mihomo_version`、`verge_mode`、`invariants`、`harness_t0_valid`、`cases[T0..T7]`、`capability_matrix_verdict`、`gate1_pass`、`gate2_default_promotion_pass`）。原始 `.pcapng` 与 `.ndjson` 仅暂存于 `0700` 权限的 `/private/tmp/cm-m1-<run_id>/`，生成脱敏 JSON（不含凭据、token、用户路径）后立即删除。
- **Gate 1（内置模式作为 0.7.0 实验性 opt-in 交付的硬门槛）**：
  - `G1.1` T0 正对照 4 类向量全部捕获，且前后 6 项环境不变式哈希逐字节一致（`env_drift == false`）。
  - `G1.2` T1 两种模式在网关 UP/DOWN 下直接 TCP/UDP 逃逸均为 0，子进程 100% 继承 GID。
  - `G1.3` T6a 零 DNS 包、T6b 仅查代理节点自身域名且零业务域名、T6c 黑洞 fail-closed 零回退系统 DNS、T6d 零 Geo DB/provider 后台下载。
  - `G1.4` T5a/T5b/T5c 在独立测试机完成各 `>= 3` 轮实测并产出脱敏 JSON，能力矩阵与向导/UI 披露零遗漏、零虚假“零泄漏”宣称。
  - `G1.5` T7 宿主机无关进程 0 断联、系统网络配置 0 变更、临时锚点正常/强杀均清理干净。
- **Gate 2（内置模式未来晋升为新装默认、取代外部 TUN 的硬门槛）**：
  - `G2.1` T5a（Chrome）、T5b（Claude Desktop）、T5c（Claude Code CLI）连续 `>= 3` 轮冷启动+活跃+静默在 Mode A 的 `en*` 上对 `claude.ai`、`claude.com`、`anthropic.com`、`api.anthropic.com` 及任意用户/API 业务域名的 `mDNSResponder` 查询必须严格为 **0**；任一应用出现业务域名泄漏即阻断默认晋升，永久保持 opt-in 并附按应用边界提示。
  - `G2.2` T5a/T5b/T5c 面向 Anthropic/Claude 端点的 TLS 握手在 Mode A 的 `en*` 上不得产生携带业务叶子证书 CA 的明文 HTTP/80 或直连 HTTPS/443 `trustd` OCSP/CRL 请求（与 `codesign --verify` 引起的 `ocsp2.apple.com` 分开定量统计）。
  - `G2.3` Mode B 保持 [checks-rs/src/vpn.rs](../checks-rs/src/vpn.rs) 全部 5/5 必检无降级，老用户绝不自动迁移；Mode B 实测边界及 Verge 推荐设置（`strict-route`、`dns-hijack`、IPv6 处理）同步更新至 [NETWORK-ISOLATION-AUDIT.md](NETWORK-ISOLATION-AUDIT.md)。
  - `G2.4` Mode A 的 ICMP/非 TCP/UDP 永久保持 `UNCOVERED_KNOWN_BOUNDARY` 分类（不得在无 `NEFilterDataProvider` 时放宽 PF 规则的 `proto { tcp udp }` 限定，以免破坏宿主机全局 ICMP）。

---

## 2. 三层访问控制方案选型与推荐原型路径

为同时满足 0.6.2 受管进程无认证协议兼容（不向 `--proxy-server` 注入明文密钥）与 0.7.0 零同机蹭用/提权目标，采用纵深三层访问控制模型。

### 2.1 Layer 1（受管应用 → 网关）：双监听拆分 + PF GID 锁定

| 监听面 | 地址与生命周期 | 访问控制与配额 | 允许流量与路由行为 |
| --- | --- | --- | --- |
| **Listener 1A（受管应用端口）** | `127.0.0.1:<app_port>`（持久化于 `gateway.json`） | PF 锚点锁死**仅允许** `group <60000+uid>` 访问；普通 `staff` 及其他 UID 进程连接直接 `RST`（`ECONNREFUSED`）；`MAX_PENDING = 128` | 无认证线速兼容（100% 保留 `protected_instances()` 恢复能力）。外部模式（`7893`）：透明 L4 TCP 转发；内置模式（`17893`）：最小 `CONNECT`（`httparse`）→ RFC 1929 SOCKS5（`ATYP=0x03`，零本地 DNS） |
| **Listener 1B（内部受控代理端口）** | `127.0.0.1:<internal_port>`（内存随机端口，不落盘） | 强制恒定时间校验 `Proxy-Authorization: Basic <base64(scope:token)>`（剥离后绝不转发上游）；独立队列 `MAX_INTERNAL_PENDING = 32`（饱和不挤占 1A）；共享 `Gate` 的 `generation`/`audit_pause` 围栏 | 仅允许 `CONNECT host:443`，拒绝 IP 字面量与回环/RFC1918；按作用域白名单限定目标：`resolver`（4 个 DNS 诊断后缀）、`checks`（48 个 `targets.json` 域名 + `claude.ai`/`claude.com` + 4 个 DNS 后缀）、`updater`（`api.anthropic.com`、`downloads.claude.ai`、`github.com`、`api.github.com`、`release-assets.githubusercontent.com`） |

- **内部调用方迁移**：`delivery` 与 `desktop_update` 优先走进程内 `Gate` 准入（或 `updater` 作用域 Listener 1B）；`cfc-checks resolver-sample` 与 `ChecksApp.swift` 启动的 `cfc-checks serve`（[checks-rs/src/gateway.rs](../checks-rs/src/gateway.rs)）经 `console-v2.sock` 获取内存级 `{"internal_port": u16, "token": "..."}` 并通过匿名 `stdin` JSON 传入（验证 `internal_port != app_port`），彻底解除对 `<app_port>` 的普通 GID 访问依赖。
- **PF 锚点契约（`com.apple/clashforclaude-<uid>`，经 `/usr/share/man/man5/pf.conf.5` 核实）**：
  ```pf
  # 外部模式活跃态（3 条）
  pass out quick on lo0 proto tcp from any to 127.0.0.1 port <app_port> group <60000+uid> keep state
  block return out quick proto { tcp udp } from any to any group <60000+uid>
  block return out quick on lo0 proto tcp from any to 127.0.0.1 port <app_port>

  # 内置模式活跃态（在上述 3 条基础上追加 2 条，共 5 条）
  pass out quick on lo0 proto tcp from any to 127.0.0.1 port 17893 user <uid> keep state
  block return out quick on lo0 proto tcp from any to 127.0.0.1 port 17893

  # Lockdown-only 降级态（若 cfc-gateway 退出或 cm_owns_listener(gateway_pid, app_port) 失败，1s 内由 cm-helper 自动切换）
  block return out quick proto { tcp udp } from any to any group <60000+uid>
  ```
  降级态在保持存活受管进程持续断网的同时，释放 `<app_port>` 防止端口蹲守或阻塞系统其他进程。

### 2.2 Layer 2（网关/探测 → 内置 Mihomo `17893`）：方案对比与推荐原型

| 候选方案 | 核心机制 | 评估与裁决 |
| --- | --- | --- |
| **方案 A：专用网关 GID（`61000+uid`）** | Root 赋予 `cfc-gateway` 专用 GID，靠 PF 限制仅 `group 61000+uid` 可连 `17893` | **否决为主方案**。缺陷：(1) 非默认 GID 要求 root 派生/re-exec 网关，破坏管理员授权前非特权启动、常驻附着与热交接；(2) 单一 PF 屏障，若外部刷新 PF 在 `<= 0.75s` 探测窗口内 `17893` 完全裸奔；(3) 无 root 无法单元测试，且复杂化 `console-v2.sock` 对端校验 |
| **方案 B（采纳）：最小 `CONNECT`/SOCKS5 + 每会话 256-bit 认证 + 轻量 PF `user <uid>` 围栏** | `cm-helper` 每次启动 Mihomo 生成 CSPRNG `128-bit user + 256-bit pass`，仅存于 `cfg/config.json`（`0440 root:nobody`）及经认证 socket 传给 `cfc-gateway` 内存；PF 追加 `user <uid>` 规则阻断 `60000+uid`、其他用户及 `nobody` SSRF | **采纳**。无需新 GID、支持无 root 集成测试、即便 PF 瞬时被清仍有 256-bit 应用层认证兜底、重启内核自动轮换密钥 |

- **基于离线 Crate 约束的线协议决策**：核查 `checks-rs/Cargo.lock` 确认已离线缓存 `reqwest 0.12.28`（含 `native-tls`/`json`，**无** `socks`/`tokio-socks`）、`httparse 1.10.1`、`base64 0.22.1`。因此内置 Mihomo `127.0.0.1:17893` 配置为：
  - `type: "mixed"`, `udp: false`, `skip-auth-prefixes: []`, `users: [{username, password}]`（同时设置顶层 `authentication: ["<user>:<pass>"]`）；
  - `cfc-gateway` 在内置模式下解析最小 `CONNECT`（`<= 8 KiB`、5s 超时、拒绝 `Transfer-Encoding` 与非零 `Content-Length`、拒绝非 `CONNECT` 返回 `405`、拒绝回环/未指定/链路本地目标），向上游 `17893` 发起二进制 **RFC 1928/1929 SOCKS5**（域名强制 `ATYP=0x03`，零本地 `getaddrinfo`，彻底消除 HTTP-to-HTTP 走私）；
  - `cfc-checks health` 与 `vpn-serve` 直接经匿名 `stdin` JSON 获取临时 `{"proxy_user","proxy_pass"}`，调用 `reqwest::Proxy::all(...).basic_auth(user, pass)` 连接 `17893`（零 `Cargo.lock` 变更、零额外 TCP 跳数）；
  - **内置模式明文 HTTP 策略**：默认强制 `CONNECT`-only（返回 `405`），消除明文出口与 HTTP/1.1 帧走私；外部 Clash Verge 模式（`7893`）维持 0.6.2 透明 L4 转发零回归。若 M2b 真实应用测试发现确有不可避免的明文 HTTP 需求，仅允许按第 9.4 节受限单请求 `Connection: close` 协议启用；若 M2b 实测发现 Mihomo `type: mixed` 存在认证缺陷，则回退至 `type: socks` + 网关内置探测专用 HTTP→SOCKS5 适配器。
- **凭据脱敏原则**：`listeners.json`（若保留）仅输出 `{name, type, listen, port, proxy, udp, auth_required: true}`，绝不含 `users`；凭据绝不出现在 CLI 参数（`ps -eww`）、环境变量、日志或用户可读文件中，内存结构体 `Drop` 时执行易失清零。

### 2.3 Layer 3（控制台 → Mihomo 控制面）：消除直连，三跳严格收口

0.6.2 [Sources/managed_mihomo.py](../Sources/managed_mihomo.py) 的 `control.sock`（`0600 uid`）未校验对端 PID/GID/可执行路径，导致受管进程（`gid=60000+uid`）或同 UID 任意脚本可直接发 `PUT /proxies/<group>` 诱导切线或持续触发 `generation` 失效。0.7.0 彻底消除该暴露面：

1. **禁止控制台直连 Mihomo 或 root 助手**：所有配置导入、选点、测速、模式切换均须经 `ClashForClaude` → `console-v2.sock` → `cfc-gateway` → `helper.sock` → `cm-helper` → `work/core.sock`。
2. **变更前先撤销放行**：任何变更型 RPC（`select`、`import_commit`、`rollback`、`set_mode`）在 `cfc-gateway` 侧**先**撤销 `Gate`（递增 `generation` 并清旧证据），并在 `cm-helper` 侧二次校验模式与白名单（外部 `7893` 模式下全部写 RPC 返回 `ERR_MODE_MISMATCH`）。
3. **可选只读交叉核验**：`cfc-checks` 优先通过 `cfc-gateway` 获取脱敏配置/节点状态；若 M3 需要独立旁路只读校验，仅开放严格只读的 `readonly.sock`（仅允许 `GET /configs` 裁剪视图与 `GET /proxies` 脱敏视图，拒绝 `gid==60000+uid` 及非已安装 `cfc-checks`/`cfc-gateway` 路径）。
4. **保留浏览器扩展（`ProxyPanel`）的受限通道**：0.7.0 用原生 `Contents/MacOS/cfc-cli --proxy-panel`（零 Python stdio NativeMessagingHost）替代 `Sources/proxy_panel.py`。`cfc-gateway` 单独暴露 `proxy-panel.sock`（`0600 uid`），强制验证对端 `uid == self && gid == 60000+uid` + `LOCAL_PEERTOKEN` + `proc_pidpath == <bundle>/Contents/MacOS/cfc-cli`，且仅开放 `status`/`block`/`resume`/`list`/`select` 五项原语（由 `cfc-gateway` 代为执行脱敏、外部共享组只读拒绝与变更前先 `invalidate_path` 屏障）；`console-v2.sock`、`helper.sock`、`work/core.sock` 对 `gid==60000+uid` 保持 100% 锁定。
5. **明确 macOS 临时签名边界**：当前应用采用 ad-hoc 签名（`TeamIdentifier=not set`）且默认安装于用户可写的 `~/Applications/Clash Monitor.app`。本文档诚实界定该 macOS DAC 边界：内核级凭据（`uid`/`gid`、`PF`）严格隔离**受管进程（`60000+uid`）及其他系统用户**，root-owned `0750 root:nobody` 运行目录防止普通进程读取 `config.json` 或绕过 `cm-helper` 白名单；若攻击者已拥有同 UID 任意代码执行权限，则属于同用户信任域失陷，继续依赖 root-owned Santa 规则保护受管 Claude 可执行文件。

---

## 3. 统一最小化 Root Protection Helper IPC 契约与防 LPE 设计

### 3.1 单一原生二进制收口

将 0.6.2 的 [Sources/firewall_watch.py](../Sources/firewall_watch.py)、[Sources/managed_mihomo.py](../Sources/managed_mihomo.py) 及 [Sources/firewall.py](../Sources/firewall.py) 的特权入口合并为单一离线编译的 Rust 二进制 `Clash Monitor.app/Contents/MacOS/cm-helper`：
- **静态链接 `Sources/status.c`**：编译期生成 `libcmstatus.a` 直接链入 `cm-helper`，消除 root 进程从用户可写的 `~/Applications` 动态加载 `CMStatus.dylib` 的劫持面。
- **零解释器与零持久化提权**：不安装 `LaunchDaemon`，不调用 `/usr/bin/python3`、`/usr/bin/ruby` 或 `/usr/sbin/lsof`，不链接任何 YAML crate（仅用离线缓存的 `serde`、`serde_json`、`sha2`、`tokio`、`libc`、`tempfile`、`base64`）。
- **固定子命令集**：一次性管理命令 `prepare`、`launch`、`selftest`、`verify`（加内部降权子命令 `_probe`/`_exec`/`_vpn`/`_code`/`_smoke`）与会话级分离守护进程 `serve`。调用 `santactl` 前必须先核验 `TeamID ZMCG7MLDV9` 严格代码签名；所有子进程清空 `DYLD_*` 与用户环境变量。

### 3.2 一次性 Rendezvous 握手与双向防 TOCTOU 鉴权

彻底淘汰用户目录下常驻可连接的控制套接字，改为“一次建连、即刻摘除路径”：

1. `cfc-gateway` 创建 `0700` 随机目录 `/private/tmp/clash-monitor-<32-hex-csprng>/`（`mkdir` 遇 `EEXIST` 直接失败）并绑定 `0600` `helper.sock`（`listen(1)`）。
2. 管理员授权拉起 `cm-helper prepare --uid <500..2500> --port <gw_port> --blocked-port <bp> --gateway-pid <pid> --gateway-birth <birth_us> --mode <external|managed> --session-token <32-hex> [--enable-santa] [--verify-isolation]`。
3. **连接前核验**：`cm-helper` 先查 `PROC_PIDTBSDINFO` 验证目标 PID 满足 `uid==ruid==expected_uid`、`gid!=60000+uid`、`rgid!=60000+uid`、`birth_us==expected`、`proc_pidpath == <self_bundle>/Contents/MacOS/cfc-gateway`，并以 `O_NOFOLLOW_ANY` 验证套接字父目录为 `0700` 且属主为 `expected_uid`。
4. **连接后双向审验**：
   - `cm-helper` 连接后调用 `cm_peer_audit_info(fd)`（见第 4.1 节），核验 `peer_euid == uid`、`peer_egid != 60000+uid`、`peer_pid == pinned_gateway_pid`、`peer_token.pid == pinned_gateway_pid`，锁定不可变 `pinned_pidversion`，并复查 `proc_pidpath` 与 `pinned_birth_us`；
   - `cfc-gateway` 在 `accept()` 返回后**立即** `unlink("helper.sock")` 并 `rmdir` 父目录，同时验证 `peer_euid == 0`、`peer_pid > 1`、`peer_token.euid == 0`、`proc_pidpath == <self_bundle>/Contents/MacOS/cm-helper`。
5. `prepare` 将已认证的套接字 FD 移交给 `cm-helper serve`（关闭其余 FD）；`serve` 通过 `kqueue(EVFILT_PROC | NOTE_EXIT)` 实时盯防 `pinned_gateway_pid`。`/private/var/run` 中从此**零用户可触达控制 socket**。

### 3.3 多路复用二进制帧协议与 RPC 契约（对齐 `gateway-rs/src/ipc.rs`）

单条已认证 `AF_UNIX` `SOCK_STREAM` 上承载定长帧：`[length: u32 BE][kind: u8][payload]`（`length` 为 `kind + payload` 总字节数，预分配前严格按分块流式读取上限校验，杜绝声明长度 OOM 放大）。

- **硬边界**：`MAX_IPC_FRAME = 1 MiB`（`ApplyManagedConfigBytes` 载荷 `<= 1 MiB` 且内嵌规范配置体 `MAX_MANAGED_CONFIG_BYTES = 512 KiB`）；M1 常规控制指令 `<= 8 KiB`（M3 扩展小 RPC `0x11..0x18 <= 16 KiB`、`Heartbeat <= 8 KiB`、`Response` 常规响应 `<= 8 KiB` / `GetProxies` 等列表响应 `<= 1 MiB`）；单帧读超时 `2.0s`、写超时 `1.0s`；JSON 嵌套深度 `<= 16`、总节点 `<= 65_536`、展开字节 `<= 4 MiB`；全部 JSON 元数据与配置启用禁止重复键校验与 `#[serde(deny_unknown_fields)]`；绝不接受任何文件路径字段。
- **统一不冲突消息标签表（M1 已实现 `0x10`/`0x11`/`0x17`/`0x18`/`0x20`，M3 增量扩展 `0x01..0x03`/`0x12..0x16`）**：

| `kind` (`u8`) | 方向 | 负载格式与语义 |
| --- | --- | --- |
| `0x01 Hello`（M3） | Helper → Gateway | UTF-8 JSON `{protocol: 2, helper_pid, mode, pf_baseline: [hex64; 2], mihomo_sha256}` |
| `0x02 HelloAck`（M3） | Gateway → Helper | UTF-8 JSON `{protocol: 2, gateway_pid, gateway_port, mode}` |
| `0x03 Heartbeat`（M3） | Helper → Gateway（主动，写入优先级严格高于 `0x20`） | 每 `750ms` 或事件触发发送 UTF-8 JSON：`{seq, checked_monotonic_ns, ok, reason, pf_ok, process_count, recheck_ps, santa, updates, mihomo: Option<{active, state, pid, birth_us, listener_owned, config_digest, route_epoch, entry_group, active_chain, tun_disabled, mode_global, restart_count}>}` |
| `0x10 ApplyManagedConfigBytes`（M1/M3） | Gateway → Helper（仅 `managed` 且 `pf_ok`） | `[u16 meta_len BE][meta_json {version, expected_digest_v2, expected_mode, request_id}][raw sanitized config JSON bytes <= 512 KiB]`：Helper 在解码阶段即无条件运行 `validate_helper_config_payload` 闭世界白名单复核与 Config Digest V2 校验，生成新 256-bit `proxy_auth`，合成 `cfg/config.json` 并启停 Mihomo，返回 `{ok, config_digest, route_epoch, proxy_auth, mihomo_pid, mihomo_birth_us}` |
| `0x11 StopManagedCore`（M1/M3） | Gateway → Helper | UTF-8 JSON `{request_id, reason}`：`killpg` 终止 Mihomo，删除 `cfg/config.json`，清空 `route_epoch` |
| `0x12 GetConfigs`（M3） | Gateway → Helper | UTF-8 JSON `{req_id}`：返回裁剪后的 `{mode, tun: {enable, auto-route}, allow-lan}` |
| `0x13 GetProxies`（M3） | Gateway → Helper | UTF-8 JSON `{req_id}`：返回脱敏代理图（`name`, `type`, `now`, `all`, `alive`, `history`, `dialer-proxy`, `provider-name`） |
| `0x14 ProxySelect`（M3） | Gateway → Helper | UTF-8 JSON `{req_id, group, member}`：验证 `group` 为白名单内 `select`（`!= GLOBAL`）且 `member` 合法，**先**作废 `route_epoch` 再向 `core.sock` 发 `PUT /proxies/<encoded>`，复查 DAG 后返回新 `route_epoch` |
| `0x15 DelayProbe`（M3） | Gateway → Helper | UTF-8 JSON `{req_id, proxy, url, timeout_ms}`：仅允许白名单叶子、`url` 属固定 `TEST_URLS`、`timeout_ms` 在 `500..=5000`，异步脱离审计循环执行，限 1 并发 + `3s` 单节点冷却 |
| `0x16 Shutdown`（M3） | Gateway → Helper | UTF-8 JSON `{req_id}`：停止 Mihomo，清理 `/private/var/run/clash-monitor-<uid>`，**保留 PF 锚点**后退出 |
| `0x17 QueryAuditSample`（M1/M3） | Gateway → Helper | UTF-8 JSON `{request_id}`：按需拉取最新 PF / 进程身份审计快照（`AuditSample` 编码校验有限时间） |
| `0x18 VerifyFirewallBaseline`（M1/M3） | Gateway → Helper | UTF-8 JSON `{request_id, app_port, expected_mode}`：校验 PF 锚点与当前代理模式及监听端口一致 |
| `0x20 Response`（M1/M3） | Helper → Gateway | UTF-8 JSON 响应帧（`HelperResponse`：`Applied` / `Stopped` / `AuditSample` / `BaselineOk` / `Error` 或 M3 `{req_id, ok, data/error_code}`） |

### 3.4 Root 运行时目录、`nobody` 降权与并发/故障闭环

- **目录布局**（`/private/var/run/clash-monitor-<uid>`，权限 `0750 root:nobody`，以 `O_NOFOLLOW_ANY` + `flock(helper.lock)` 防竞争，普通 `<uid>` 访问即获 `EACCES`）：
  - `bin/mihomo`（`0550 root:nobody`）：从 Helper 自身 `proc_pidpath(getpid())` 定位 `<bundle>/Contents/Helpers/mihomo`，以 `O_RDONLY | O_NOFOLLOW_ANY` 读入内存缓冲区并核验等于编译期常量 `MIHOMO_SHA256` 后再写入；校验不符直接拒启。
  - `cfg/`（`0750 root:nobody`）与原子替换的 `cfg/config.json`（`0440 root:nobody`）：`nobody` 仅可读不可改/不可 `chmod`，`<uid>` 完全不可访问。
  - `work/`（`0700 nobody:nobody`）：存放 `core.sock`（及若 M-1 确需的只读 `0440 root:nobody` 最小空 Geo 桩）。
  - `admin.sock`（`0600 root:wheel`，校验 `peer_uid == 0` + `proc_pidpath == self_path`）：供一次性 `cm-helper launch` 确认内置模式存活，并通过匿名管道将临时回环凭据传给降权 `_vpn` 预检，全程不暴露给 `<uid>` 或被拉起的受管应用。
- **macOS `nobody` 彻底隔离**：动态调用 `getpwnam("nobody")` 获取 `4294967294:4294967294`（严禁硬编码 `65534`）；在 `pre_exec`（仅异步信号安全调用）中执行 `setgroups(1, &nobody_gid)` 清除 macOS 默认附带的 `everyone`/`localaccounts` 附加组、`setgid`、`setuid` 并自检 6 项 ID 全为 `nobody`，设置 `RLIMIT_CORE = 0`、`setsid()`（保证退出时 `killpg` 原子清理子进程树），stderr 接入带凭据脱敏的有界环形缓冲。
- **心跳隔离与故障闭环**：
  - 独立 **Audit Actor** 专职执行 `750ms` PF + 进程审计 + `cm_owns_listener`，与 RPC/Santa/Updates 任务彻底解耦，确保 `3.5s` `DelayProbe` 或 `1 MiB` `ApplyConfig` 对心跳引入的抖动 `<= 50ms`。
  - **PF 篡改/缺失**：同步 `killpg` 终止 Mihomo 并立即发 `ok=false` 心跳（绝不触碰宿主机无关应用）。
  - **Helper 强杀或断连**：Gateway 在 `AUDIT_LEASE = 2.5s` 内进入阻断，PF 锚点保持完整。
  - **Gateway 退出**：`kqueue(NOTE_EXIT)` 触发 Helper 立即终止 Mihomo、清空 `/private/var/run/clash-monitor-<uid>` 并退出，保留 PF 锚点使残留受管应用维持断网。
  - **Mihomo 崩溃**：立即触发 `Gate.block()`，按 `[1s, 2s, 5s, 15s]` 有限退避重启（5 分钟上限 5 次），**严禁**回退外部 Verge `7893` 或直连。
  - **睡眠唤醒**：全链路基于 `CLOCK_MONOTONIC`，休眠 `>= 2.5s` 唤醒即刻判定过期。
  - **外部模式保护**：`mode=external` 时不建 `/private/var/run/clash-monitor-<uid>`、不启 Mihomo、拒绝一切 Mihomo RPC（`ERR_MODE_MISMATCH`）。

### 3.5 防 LPE 关键威胁与缓解对照

| 提权/绕过面 | 阻断措施 |
| --- | --- |
| 伪造网关或劫持 0.6.2 `control.sock` | 彻底废除 `control.sock`；一次性 `0700` 随机目录 rendezvous + `accept` 即删除 + 双向 `LOCAL_PEERTOKEN` (`pidversion`) + `birth_us` + `proc_pidpath` 校验，明拒 `gid=60000+uid` |
| 路径传递 / 符号链接 / firmlink / 硬链接 TOCTOU | 零用户文件路径入参（配置严格以 JSON 字节流传输）；包内 `mihomo` 经 `O_NOFOLLOW_ANY` 打开并整文件校验编译期 `MIHOMO_SHA256` 后从内存写入 root 目录 |
| Root 侧解析器漏洞或危险 Mihomo 指令走私 | Root 零 YAML 依赖；`serde_json` + `deny_unknown_fields` + 深度 `<= 16` + 闭世界重新合成 `config.json` |
| `~/Applications` 下动态库劫持 | `Sources/status.c` 静态链接入 `cm-helper`，清空 `DYLD_*` |
| 被攻陷的 `nobody` 内核篡改配置或留孤儿 | `bin/` `0550`、`cfg/config.json` `0440 root:nobody`、清除附加组、`RLIMIT_CORE=0`、`setsid` + `killpg` |

---

## 4. `status.c` 原生监听归属核验（`cm_owns_listener`）设计

彻底取代 [Sources/managed_mihomo.py](../Sources/managed_mihomo.py) 中每 0.4 秒派生一次 root `/usr/sbin/lsof` 的做法（消除约 15–50ms/次、日均 ~216,000 次 root fork），全部采用公开 macOS SDK 头文件（`<libproc.h>`、`<sys/proc.h>`、`<sys/socket.h>`、`<arpa/inet.h>`），不依赖私有 `PROC_PIDUNIQIDENTIFIERINFO`，保证 macOS 13–26+ ABI 稳定。

### 4.1 C 公共 ABI 与状态码契约（[Sources/status.c](../Sources/status.c)，0.7.0 M1 增量导出）

以下 4 个函数与 2 个类型为 0.7.0 M1 增量新增（v0.6.2 中不存在，对既有 0.6.2 `CMStatus.dylib` 导出及单测零破坏）：

```c
enum cm_listener_result {
    CM_LISTEN_OWNED           =   1, /* 存活且通过全项核验的进程独占 127.0.0.1:port TCP 监听 */
    CM_LISTEN_NOT_FOUND       =   0, /* 进程完整扫描结束，未发现匹配监听 */
    CM_LISTEN_INVALID         =  -1, /* 参数非法（pid<=0, port==0, uid/gid==UINT32_MAX, 空路径） */
    CM_LISTEN_NO_PROC         =  -2, /* PROC_PIDTBSDINFO 失败（ESRCH/EPERM/短读） */
    CM_LISTEN_NOT_ALIVE       =  -3, /* 进程不在 SRUN/SSLEEP（如 SZOMB/SIDL/SSTOP）或含 PROC_FLAG_INEXIT */
    CM_LISTEN_CRED_MISMATCH   =  -4, /* pbi_uid/ruid/svuid != uid 或 pbi_gid/rgid/svgid != gid */
    CM_LISTEN_BIRTH_MISMATCH  =  -5, /* 启动时间为 0/溢出 或 != 调用方期望 birth */
    CM_LISTEN_PATH_MISMATCH   =  -6, /* proc_pidpath 失败或逐字节 strcmp != expected_path */
    CM_LISTEN_FDS_ERROR       =  -7, /* PROC_PIDLISTFDS/SOCKETINFO 异常、OOM 或 3 次重试后仍截断 */
    CM_LISTEN_CHANGED         =  -8, /* 扫描后二次 PROC_PIDTBSDINFO 不一致（退出/PID复用/凭据漂移） */
    CM_LISTEN_REUSEPORT       =  -9, /* 匹配到 127.0.0.1:port 但设置了 SO_REUSEPORT */
    CM_LISTEN_UNEXPECTED_BIND = -10, /* strict_no_extra!=0：检测到多余 INET/INET6 TCP 监听或敏感 UDP 绑定 */
};

struct cm_peer_info {
    int32_t  pid;
    uint32_t euid;
    uint32_t egid;
    uint32_t ruid;
    uint32_t rgid;
    int32_t  pidversion;
    uint64_t birth_us;
    uint32_t audit_uid;
    uint32_t audit_asid;
    char     path[4096]; /* PROC_PIDPATHINFO_MAXSIZE */
};

/* 严格布尔包装：仅当 CM_LISTEN_OWNED 时返回 1，其余一律返回 0（杜绝 -1 真值 fail-open） */
int cm_owns_listener(int pid, uint32_t uid, uint32_t gid, uint16_t port);

/* 细粒度诊断核验（strict_no_extra!=0 时拒绝意料外 INET/INET6 TCP 监听或敏感 UDP 绑定） */
int cm_check_listener(int pid, uint64_t birth, uint32_t uid, uint32_t gid,
                      const char *expected_path, uint16_t port,
                      int strict_no_extra);

/* 采集已核验存活进程的微秒启动时间戳 (pbi_start_tvsec * 1e6 + pbi_start_tvusec)，成功返回 1 */
int cm_process_birth(int pid, uint32_t uid, uint32_t gid,
                     const char *expected_path, uint64_t *birth_out);

/* Unix socket 对端全量鉴权（getpeereid + LOCAL_PEERPID + LOCAL_PEERTOKEN + proc_pidpath + birth_us），成功返回 1 */
int cm_peer_audit_info(int sock_fd, struct cm_peer_info *out);
```

> **严格模式补充**：`cm-helper` 巡检内置 Mihomo 时传入 `strict_no_extra = 1`，在同一 FD 列表中拒绝任何非目标端口的 INET/INET6 TCP 监听（如 `0.0.0.0`、IPv6 或多余端口）以及敏感 UDP 绑定（`53`、`5353`、`7890..7899`、`9090`、`17893`），发现即返回 `CM_LISTEN_UNEXPECTED_BIND (-10)` 并 fail-closed。对 `PROC_PIDFDSOCKETINFO` 的非预期短读或非瞬态内核错误直接 fail-closed 返回 `CM_LISTEN_FDS_ERROR (-7)`（仅对 `n == 0` 且 `errno ∈ {EBADF, ENOTSOCK, ENOENT}` 的瞬时关闭 FD 标记部分扫描）。

### 4.2 括号式内核快照验证算法（7 步精确规格）

1. **参数防呆**：拒绝 `pid <= 0`、`port == 0`、`uid == UINT32_MAX`、`gid == UINT32_MAX` 或 `expected_path != NULL && expected_path[0] == '\0'`。以无符号 `uint32_t` 原生支持 macOS `nobody = 4294967294 (0xfffffffe)`，绝不作有符号负值处理。
2. **前置进程快照（`PROC_PIDTBSDINFO`）**：要求返回字节等于 `sizeof(before)` 且 `pbi_pid == (uint32_t)pid`；拒绝 `pbi_status ∈ {SZOMB, SIDL, SSTOP}` 或 `pbi_flags & PROC_FLAG_INEXIT`；核验全部 6 项内核凭据（`pbi_uid == pbi_ruid == pbi_svuid == uid` 且 `pbi_gid == pbi_rgid == pbi_svgid == gid`）；无溢出计算 `observed_birth = pbi_start_tvsec * 1_000_000ULL + pbi_start_tvusec`，要求非零且 `birth == 0 || observed_birth == birth`。
3. **规范路径核验**：若 `expected_path != NULL`，要求 `proc_pidpath` 返回 `0 < len < sizeof(path)` 且精确字节 `strcmp(path, expected_path) == 0`。C 层绝不调用 `realpath()`（避免符号链接竞争），调用方须先将 `/var/run/...` 规范化为 `/private/var/run/...`。
4. **有界 FD 枚举（`PROC_PIDLISTFDS`）**：最多 3 次尝试（初始预留 `+64` 槽位，遇 `bytes >= cap` 倍增，硬上限 `1 MiB` = 131,072 FD）；若溢出、OOM 或 3 次后仍截断则返回 `CM_LISTEN_FDS_ERROR (-7)`。
5. **逐 Socket 精准匹配（`PROC_PIDFDSOCKETINFO`）**：仅查 `proc_fdtype == PROX_FDTYPE_SOCKET`。若单 FD 返回长度不符：遇 `ESRCH`/`EPERM` 立即中止返回 `CM_LISTEN_CHANGED (-8)`，其余（如瞬时关闭的客户端连接 `EBADF`）跳过继续。命中目标监听须同时满足：
   - `soi_kind == SOCKINFO_TCP && soi_protocol == IPPROTO_TCP && soi_type == SOCK_STREAM`
   - `soi_family == AF_INET || soi_family == AF_INET6`
   - `tcpsi_state == TSI_S_LISTEN && insi_fport == 0`
   - `0 < insi_lport <= 0xffff && ntohs((uint16_t)insi_lport) == port`
   - `ntohl(insi_laddr.ina_46.i46a_addr4.s_addr) == INADDR_LOOPBACK`（`0x7f000001`）
   - **分族标志精确校核（对齐 XNU `in6_pcbbind`/`fill_socketinfo`）**：
     - `AF_INET`：必须 `(insi_vflag & INI_IPV4) && !(insi_vflag & INI_IPV6)`；
     - `AF_INET6`：仅接受双栈 IPv4 映射回环 `::ffff:127.0.0.1`——即 `(insi_vflag & INI_IPV4) && !(insi_vflag & INI_IPV6)` 或 `(insi_vflag & INI_IPV6) && IN6_IS_ADDR_V4MAPPED(&insi_laddr.ina_6)`。严格拒绝 `0.0.0.0`、`[::]`、`[::1]` 以及尾 32 位碰巧为 `0x7f000001` 的伪造 IPv6（如 `::7f00:1`、`2001:db8::7f00:1`）。
   - **拒绝 `SO_REUSEPORT`**：若 `soi_options & SO_REUSEPORT` 置位则记 `saw_reuseport = 1` 且不予放行（同时允许 Go `net.Listen` 默认设置的 `SO_REUSEADDR`）。
6. **后置复验防 PID 复用**：释放 FD 列表后再次校验 `proc_pidpath`（若传）与 `PROC_PIDTBSDINFO`，要求 `after.pbi_start_tvsec == before.pbi_start_tvsec && after.pbi_start_tvusec == before.pbi_start_tvusec` 及 6 项凭据一致，否则返回 `CM_LISTEN_CHANGED (-8)`。
7. **确定性返回**：`found ? CM_LISTEN_OWNED : (saw_reuseport ? CM_LISTEN_REUSEPORT : CM_LISTEN_NOT_FOUND)`。

### 4.3 多语言绑定与性能验收

- **Python 过渡绑定（[Sources/native_status.py](../Sources/native_status.py) 与 [Sources/managed_mihomo.py](../Sources/managed_mihomo.py)）**：`ctypes` 调用前严格验证 Python 整数范围（`0 < pid <= 0x7fffffff`、`0 <= uid/gid < 0xffffffff`、`1 <= port <= 65535`）与路径无内嵌 NUL；仅在 C 返回 `1` 时返回 `True`。`managed_mihomo.py` 作为 `__main__` 在 `python3 -I` 隔离模式下启动时先插入 `SUPERVISOR.parent` 到 `sys.path` 再导入 `native_status`，启动子进程后立即采集 `core_birth` 并嵌入 `generation`（`f'{core.pid}:{core_birth}:{path}'`），消除 `lsof` 调用（仅在无 `.dylib` 的源码态调试保留降级）。
- **0.7.0 Rust 静态链接**：`cm-helper` 的 `build.rs` 使用离线缓存的 `cc = "=1.2.56"`（或 `xcrun clang -O3 -Wall -Wextra -Werror -target arm64-apple-macosx13.0` + `ar`）将 `Sources/status.c` 静态编译为 `libcmstatus.a`，搭配 `libc = "=0.2.183"` 暴露安全包装；仅在 root `cm-helper` 内调用（非特权 `cfc-gateway` 查 `nobody` 进程会遇 `EPERM`）。
- **编译与性能门禁**：`-Wall -Wextra -Werror` 零告警；存活监听进程单次核验中位耗时 `< 100µs`；[tests/test_native_status.py](../tests/test_native_status.py) 覆盖正例、全部伪造地址、`SO_REUSEPORT`、`SIGSTOP`/`SIGCONT`、真实 `SZOMB`、`birth+1` 错配与 `nobody` 无符号边界。

---

## 5. Config Digest V2 规范化与 Rust YAML 依赖替换方案

### 5.1 CanonicalValue 与域分离 Config Digest V2

为彻底修复 0.6.2 中 Ruby `Hash#sort.to_h` 仅做浅层键排序（导致 `reality-opts`/`ws-opts.headers` 等嵌套对象键重排即误触发信任失效）的问题，同时避开 RFC 8785 (JCS) UTF-16 代理对排序与 Rust/Python 原生排序的差异，裁决采用 **递归 UTF-8 / Unicode 标量值键排序的紧凑 RFC 8259 JSON**：

- **数据模型 `CanonicalValue`**：`Null | Bool(bool) | Int(i64) | Uint(u64) | Float(f64 有限数, -0.0 -> 0.0; 内置 Schema 禁浮点) | String(String) | Array(Vec<CanonicalValue>, 严格保序) | Object(BTreeMap<String, CanonicalValue>, 仅字符串键, 递归按 UTF-8 字节序排序)`。紧凑序列化无空格、原始 UTF-8、最小控制符转义，Rust `serde_json::to_vec` 与 Python `json.dumps(..., ensure_ascii=False, separators=(',', ':'), sort_keys=True, allow_nan=False)` 逐字节一致。
- **域分离公式**：`hex_lower(SHA-256(domain_tag || b"\n" || canonical_json_bytes))`

| 域标签（`domain_tag`） | 规范负载内容 | 核心敏感项 |
| --- | --- | --- |
| `cm-digest-v2:proxy-def` | 单个代理节点的完整规范化 `Object`（按名称唯一索引） | `server`/`port`/`uuid`/`password`/`flow`/`tls`/`servername`/`sni`/`alpn` 顺序/`client-fingerprint`/`skip-cert-verify`/`reality-opts`/`ws-opts`/`grpc-opts`/`dialer-proxy` 等任一改动即翻转 |
| `cm-digest-v2:external-failover` | `{v:2, kind:"external-failover", group, fallback, test_url, members:[{name, type:<ascii_lower>, def_sha256}]}` | `members` 数组严格保持主备优先级顺序（`[A,B]` != `[B,A]`）；重排配置文件中无关代理声明顺序不误报 |
| `cm-digest-v2:managed-failover` | 在上述基础上增加 `{interval, tolerance, timeout, lazy, dns_bootstrap_mode, proxy_server_nameservers}` | 任何回退参数或引导 DNS 策略变化均强制重新确认 |
| `cm-digest-v2:managed-config` | `{v:2, kind:"managed-config", mode, ipv6, geodata_mode, dns, listeners, proxies:<BTreeMap by name>, proxy_groups, rules}` | 用于 `cfc-gateway` ↔ `cm-helper` 跨进程字节流一致性核验 |
| `cm-digest-v2:external-route` | 规范监听器 + 可达代理/组定义 + 控制器实时路由元组 | 用于外部模式运行时路径漂移检测 |

- **磁盘 Pin 契约**（位于 `~/Library/Application Support/ClashForClaude/`，目录须为 `0o700`、非符号链接、UID 匹配）：
  - 外部模式：`fallback-v2.sha256`；内置模式：`managed-fallback-v2.sha256`。
  - 打开方式：`O_NOFOLLOW | O_NONBLOCK` + `fstat` 校验常规文件、UID 匹配、`st_mode & 0o077 == 0`（`0o600`）、精确 68 字节匹配 `^v2:[a-f0-9]{64}\n$`。写入使用原子临时文件 + `fsync` + `rename`（仅在用户显式登记/复核时覆盖）。

### 5.2 V1 → V2 四态 Fail-Closed 迁移状态机

0.7.0 彻底移除 Ruby 运行时，同时为 0.6.2 老用户提供零静默自学习的平滑迁移：

1. **状态 1（存在合法 `fallback-v2.sha256`）**：直接使用 V2 校验，**永不再读取** `fallback-v1.sha256`。
2. **状态 2（存在损坏/权限异常的 `fallback-v2.sha256`）**：立即 fail-closed 报错并要求用户显式重新登记，**严禁降级回退** V1（防降级攻击）。
3. **状态 3（无 V2、存在 65 字节 `fallback-v1.sha256`）**：仅外部模式进入只读迁移校验——使用纯 Rust 只读 `v1_compat_digest`（以 `IndexMap` 保留原始嵌套键插入顺序以 100% 复现 0.6.2 [Sources/failover.py](../Sources/failover.py)，经 `>= 20` 组含 ASCII/CJK/Emoji 与嵌套 `reality-opts`/`ws-opts` 的跨语言黄金样本核验一致）。**仅当** `v1_compat_digest` 加密匹配 `fallback-v1.sha256` 且全部 V2 安全检查通过时，原子写入 `fallback-v2.sha256`；任何不匹配或 YAML 1.1 歧义（如 `yes`/`no`/八进制）均 fail-closed，不写 V2。
4. **状态 4（两者皆无，或处于内置模式）**：内置模式绝不读取外部 `fallback-v1/v2`，只认 `managed-fallback-v2.sha256`；未登记即保持不可信态等待用户确认。

### 5.3 YAML DoS / 解析差异防御与 `serde_yaml 0.9` 替换路线

对现网代码审计确认了 [checks-rs/src/listeners.rs](../checks-rs/src/listeners.rs) 第 183 行的四项实质风险：(1) 反序列化为 `serde_json::Value` 导致重复键静默后覆盖（绕过 `serde_yaml::Mapping` 的重复键报错，与 Go `yaml.v3` 产生解析差异）；(2) 已归档的 `serde_yaml 0.9.34+deprecated`（`RUSTSEC-2024-0320`，底层 `unsafe-libyaml 0.2.11` 含 224 处 `unsafe`）在 `src/de.rs:479` 允许别名跳转高达 `events * 100`（2 MiB 输入约 1 亿次跳转且不扣减深度，瞬间 Billion Laughs OOM）；(3) `deserialize_str` 将 `true`/`123`/`!tag` 静默强转为字符串引发键碰撞；(4) `<<` 合并键与多文档 `---` 在 Go `yaml.v3` 与 `serde_yaml` 间语义分歧。

- **统一 `ParseBudget` 与 `YamlBackend` 契约**：
  - `max_input_bytes = 2 MiB`、`max_events = 250_000`、`max_depth = 32`、`max_total_nodes = 250_000`、`max_expanded_bytes = 16 MiB`、`max_anchors = 512`、`max_aliases_expanded = 0`（内置 YAML 导入）/ `1_024`（外部 `clash-verge.yaml`）、`max_alias_depth = 4`、`max_documents = 1`；强制拒绝 `<<` 合并键、自定义标签（`!tag`/`!!ruby/object`/`!!binary`）、非字符串键、UTF-16/32 BOM、非法 UTF-8 及标识符内嵌 NUL。
- **两阶段无外网演进路径**：
  1. **M1/M2（离线冻锁立即止血）**：不修改 `Cargo.lock`，在非特权进程中用自定义 `BudgetedCanonicalSeed`（`DeserializeSeed` + `Visitor`）包裹 `serde_yaml::Deserializer::from_slice`，键反序列化一律调用 `deserialize_any`（仅接受字符串），同步在每次回调扣减深度/节点/展开字节预算并拒绝全深度重复键。同步升级 `checks-rs/src/listeners.rs` 的 `Snapshot`（保留 `kqueue EVFILT_VNODE` + `Stamp` + 零凭据缓存，同时保存 `raw_digest` 与 `semantic_digest_v2`，任一未变才保留结果）。
  2. **M2b / 0.7.0 GA（正式换核）**：在单一受审离线 vendor 变更中，仅替换 `YamlBackend` 后端为纯 Rust `#![forbid(unsafe_code)]` 的 **`saphyr-parser`**（直接对接流式 `EventReceiver`，约 300 行 `CanonicalYamlBuilder`，在事件层直接拦截 `Event::Alias` 环路与上限），彻底从 `cargo tree` 清除 `serde_yaml` 与 `unsafe-libyaml`。明确**否决** `serde_yml`（仍封装 c2rust unsafe libyaml）与自研 YAML 解析器（解析差异风险过高）。
  3. **Zero-YAML Root TCB**：`cm-helper` 全生命周期仅使用 `serde_json`（配拒绝重复键的 `StrictJsonSeed`）+ `sha2`，经 CI 审计确保 `cm-helper` 依赖树中 YAML crate 数为 0。

---

## 6. 内置 Mihomo 最小配置、显式引导 DNS 与 Geo DB 裁剪方案

### 6.1 解耦原则与两阶段闭世界运行时 JSON Schema

彻底拆除 [Sources/managed_mihomo.py](../Sources/managed_mihomo.py) 与 [scripts/package-chromium.sh](../scripts/package-chromium.sh) 的历史耦合（移除基于文件/目录存在性的自动托管与 `guard.py` 隐式分支），由 `cfc-gateway` 与 `cm-helper` 共享同一 Rust Schema 校验库（`#[serde(deny_unknown_fields)]`），明确划分**两阶段边界**：

1. **阶段 1 · Gateway → Helper 传输 IR（`digest::sanitize_managed_config` 产出、`ipc::validate_helper_config_payload` 无条件复核、`cm-digest-v2:managed-config` 扁平顶层摘要）**：包含规范安全基线字段（`mode: "global"`、`allow-lan: false`、`bind-address: "127.0.0.1"`、5 个旧端口全 `0`、`log-level`、`ipv6: false`、`find-process-mode: "off"`、`tcp-concurrent: false`、`unified-delay: true`、`geo-auto-update: false`、`geodata-mode: false`、`profile`、`tun`、`dns`、`proxies`（`<= 64`）、`proxy-groups`（`<= 16`，不含 `GLOBAL`，仅 `select`/`fallback`，DAG 深度 `<= 4`）、`listeners[0]`（`127.0.0.1:17893`、`udp: false`、不含 `users`）及 `rules: []`）。**阶段 1 IR 严禁包含任何由 root 助手独立合成的字段**（`GLOBAL` 组、`authentication`、`skip-auth-prefixes`、`listeners[0].users`、`external-controller*`），防止非特权侧注入控制路径或覆盖会话凭据。
2. **阶段 2 · Root `cm-helper` 最终合成的 `/private/var/run/clash-monitor-<uid>/cfg/config.json`（`0440 root:nobody`）**：在阶段 1 IR 通过闭世界白名单与 `expected_digest_v2` 核验后，由 `cm-helper` 独立注入 `external-controller`、`external-controller-unix`、`GLOBAL` 组、CSPRNG `authentication`/`listeners[0].users` 与 `skip-auth-prefixes: []`：

```json
{
  "mode": "global",
  "allow-lan": false,
  "bind-address": "127.0.0.1",
  "mixed-port": 0, "port": 0, "socks-port": 0, "redir-port": 0, "tproxy-port": 0,
  "log-level": "warning",
  "ipv6": false,
  "find-process-mode": "off",
  "tcp-concurrent": false,
  "unified-delay": true,
  "geo-auto-update": false,
  "geodata-mode": false,
  "profile": { "store-selected": false, "store-fake-ip": false },
  "tun": { "enable": false, "auto-route": false, "auto-detect-interface": false },
  "external-controller": "",
  "external-controller-unix": "/private/var/run/clash-monitor-<uid>/work/core.sock",
  "authentication": ["<128b-hex>:<256b-hex>"],
  "skip-auth-prefixes": [],
  "dns": { "...见 6.3 节..." },
  "proxies": [ "...仅 VLESS / Trojan 白名单..." ],
  "proxy-groups": [
    "...仅 select / fallback 白名单...",
    { "name": "GLOBAL", "type": "select", "proxies": ["<entry_group>"] }
  ],
  "listeners": [{
    "name": "protected-gateway", "type": "mixed",
    "listen": "127.0.0.1", "port": 17893,
    "proxy": "<entry_group>", "udp": false,
    "users": [{ "username": "<128b-hex>", "password": "<256b-hex>" }]
  }],
  "rules": []
}
```

> **关于 `rules`**：首选 `rules: []`（在 `mode: "global"` 下完全不触发任何规则/Geo 加载）；仅当 M-1/M2b 实测确认 pinned Mihomo 拒绝空规则数组时，降级合成 `["MATCH,<entry_group>"]`。严禁复制用户导入文件中的任何 `rules`、`proxy-providers`、`rule-providers`、`script`、`external-ui*` 或 `geox-url`。

### 6.2 节点与代理组白名单（仅 VLESS + 实测 Trojan）

- **通用约束**：名称 `1..=128` 字节 UTF-8、禁控制字符与 `/\%?#`、禁保留名（不区分大小写的 `DIRECT`/`GLOBAL`/`PASS`/`COMPATIBLE`/`REJECT`/`REJECT-DROP`/`.`/`..`）、全配置唯一；`server` 必须为公网 IP 或合法 RFC 1123 域名（严禁回环/私有/链路本地/Fake-IP/多播/`localhost`/`*.local`）；`port` 在 `1..=65535`；全节点强制 `udp: false`、`skip-cert-verify` 仅允许省略或 `false`（**修复** 0.6.2 `managed_mihomo.py` 放行 `skip-cert-verify: true` 的漏洞）；全节点禁用 `dialer-proxy`、`interface-name`、`routing-mark`、`smux`、`ss-opts`。
- **VLESS 白名单**：必填 `name`、`type: "vless"`、`server`、`port`、`uuid`（严格 RFC 4122 36 字符）、**`tls: true`**（禁明文 VLESS）；选填 `flow`（`""`/`xtls-rprx-vision`，仅 `tcp`）、`network`（`tcp`/`ws`/`grpc`）、`servername`（`server` 为 IP 或启用 `reality-opts` 时**必填**）、`client-fingerprint`（固定 uTLS 枚举，`reality-opts` 时必填）、`alpn`（`h2`/`http/1.1`）、`packet-encoding`（`""`/`xudp`/`packetaddr`）、`reality-opts {public-key(43字符base64url), short-id?(0..=16hex)}`（仅 `tcp`/`grpc`）、`ws-opts {path("/..." <=512 ASCII), headers?:{Host}, max-early-data?:0..=4096, early-data-header-name?:"Sec-WebSocket-Protocol"}`（仅 `ws`）、`grpc-opts {grpc-service-name(1..=128 ASCII)}`（仅 `grpc`）。
- **Trojan 白名单**：必填 `name`、`type: "trojan"`、`server`、`port`、`password`（`1..=256` 字节，禁 CR/LF/NUL）；选填 `sni`（`server` 为 IP 时**必填**）、`network`（`tcp`/`ws`/`grpc`）、`alpn`、`client-fingerprint`、`ws-opts`、`grpc-opts`。禁用 `reality-opts`、`ss-opts`、`tls: false`。
- **代理组白名单（0.7.0 严格收口）**：仅允许 `select`（1..=64 成员）与 `fallback`（2..=8 唯一 `vless`/`trojan` 叶子、`url` 仅限固定 `TEST_URLS`、`interval` `60..=3600` 默认 `300`、`timeout` `1000..=5000` 默认 `3500`、`lazy` 默认 `true`）。单一入口 `select` 组供 `listeners[0].proxy` 引用，DAG 深度 `<= 4` 且无环；0.7.0 禁止 `url-test`、`load-balance`、`relay`、`use`/`filter`/`include-all`。同步将 `route_signature` 校验从仅 `vless` 扩展至 `vless | trojan`。

### 6.3 两级显式引导 DNS 策略（零静默系统 DNS 回退）

公共基线字段固定为：`enable: true`、`use-hosts: false`、`use-system-hosts: false`、`enhanced-mode: "redir-host"`、`prefer-h3: false`、`respect-rules: false`、`fallback: []`、`fallback-filter: {geoip: false}`、`nameserver: ["https://1.1.1.1/dns-query#GLOBAL", "https://1.0.0.1/dns-query#GLOBAL"]`（业务域名经代理隧道解析），且严格禁止 `dns.listen`、`direct-nameserver`、`nameserver-policy`、`fake-ip-*`。

| 级别 | 适用条件 | `default-nameserver` 与 `proxy-server-nameserver` 合成规则 | 安全保证 |
| --- | --- | --- | --- |
| **Tier 1（推荐默认）：`ip_only_zero_bootstrap_dns`** | 所有配置节点的 `server` 均为公网 IP 字面量，且已配置真实 `servername`/`sni` 供 TLS 证书校验 | `default-nameserver: ["127.0.0.1:1"]`<br>`proxy-server-nameserver: ["tcp://127.0.0.1:1"]`（回环 fail-closed 陷阱） | Mihomo 启动、稳定代理、切线、测速全程发出 **0 条**直连 DNS 报文（T6a 验证） |
| **Tier 2（用户显式 opt-in）：`explicit_bootstrap_dns`** | 存在域名型代理节点，用户在导入向导中显式确认引导解析器 | `default-nameserver: ["127.0.0.1:1"]`<br>`proxy-server-nameserver`: 1..=2 个经校验的**公网 IP 字面量** DoH/DoT（正则 `^https://<global-ip>(:<port>)?/dns-query$` 或 `^tls://<global-ip>:<port>$`）。内置预设覆盖境内与境外可达项：`223.5.5.5`/`223.6.6.6`、`1.12.12.12`、`1.1.1.1`/`1.0.0.1`、`9.9.9.9`/`149.112.112.112`、`8.8.8.8`/`8.8.4.4` | 硬拒 `system`/`dhcp://`/明文 UDP 53/域名 URL；解析器不可达时 fail-closed，绝不回落 `/etc/resolv.conf`（T6b/T6c 验证） |

### 6.4 Geo DB 裁剪四变体离线验证矩阵与体积预算

剔除 4 份 Geo 数据库可减少约 31–47 MiB 未压缩体积（约 18–31 MiB 压缩体积），同时消除 MaxMind GeoLite2 EULA / CC-BY-SA-4.0 许可风险。离线验证按以下优先级依次裁定：

| 变体 | 内容 | 验证目标与选用策略 |
| --- | --- | --- |
| **V0（首选目标）** | 工作目录 0 个 Geo DB 文件 | `mode: global` + `rules: []` + `geodata-mode: false` + `geo-auto-update: false` + `fallback-filter.geoip: false` 下离线启动、代理、切线、测速全程 0 出站下载、0 `cache.db`/Geo 落盘 |
| **V1（次选降级）** | `< 1 KiB` 净室自生成的合法空 `Country.mmdb` 桩（MIT/自产，含构建脚本） | 仅当 pinned Mihomo 在无 `Country.mmdb` 时硬报错退出时启用；验证 0 出站下载与零第三方许可污染 |
| **V2（最后降级）** | 最小 GPLv3 源码补丁跳过非规则模式 Geo 初始化 | 同步发布完整补丁于对应源码包中，验证 0 出站下载 |
| **V3（必测负对照）** | 故意注入一条 `GEOIP` 规则 | 必须稳定触发下载检测告警/拦截，证明观测夹具非假阴性 |

- **二进制裁剪与体积预算**：arm64 Mihomo 编译使用 `CGO_ENABLED=0`、**不启用** `with_gvisor`（内置模式已关 TUN，同时减小攻击面与二进制尺寸）、`-trimpath -ldflags="-s -w -buildid="`、**禁用 UPX**（UPX 会破坏 macOS Mach-O 代码签名）。
- **0.7.0 轻量 ZIP 目标**：压缩包 **`~13–22 MiB`（目标 `<= 32 MiB`，硬上限 `< 64 MiB` 对齐 `delivery.py::MAX_ARCHIVE`）**；解压后 **`<= 120 MiB`（硬上限 `< 160 MiB` 对齐 `handoff.py`）**；条目数 **`<= 150`（硬上限 `<= 1024`）**。

---

## 7. GPLv3 §6 发布合规、主仓库 LICENSE 与 0.6.2 升级兼容清单

### 7.1 GPLv3 §6(d) 对应源码与可复现构建清单

1. **同站点自托管对应源码**：严禁仅在文档中放一个指向 `github.com/MetaCubeX/mihomo` 的链接（避免上游删库/DMCA 导致违反 §6(d)）。每次发布须在同一 GitHub Release 同步上传自包含归档 `mihomo-<tag>-<shortsha>-corresponding-source.tar.gz`，内含：上游完整源码树、`go mod vendor` 全部依赖、确定性构建脚本 `build-mihomo.sh`、`BUILD-INFO.json`、GPLv3 原文 `LICENSE`、`MIHOMO-THIRD-PARTY-NOTICES.txt`；另存不可变离线备份至少 **3 年**。
2. **锁定构建与双重摘要核验**：建立 `scripts/mihomo-pin.json`（锁定上游 URL、Tag、40 位 Commit SHA、含 vendor 源码包 SHA-256、Go 版本、精确 `-tags` 与签名前 arm64 二进制 SHA-256），与 `scripts/package-chromium.sh` 和 `CFC_MIHOMO_BUNDLE` 彻底解耦：
   ```sh
   CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build \
     -mod=vendor -trimpath -tags "<exact-pinned-tags>" \
     -ldflags="-s -w -buildid= -X github.com/metacubex/mihomo/constant.Version=<tag> -X github.com/metacubex/mihomo/constant.BuildTime=<commit-utc-iso8601>" \
     -o mihomo .
   ```
   先核验未签名 Mach-O 的 SHA-256 与 pin 一致，再执行 `codesign --force --sign -`，记录签名后 SHA-256 写入 `cm-helper` 编译期常量，最后对外层 `Clash Monitor.app` 签名。
3. **路径洁净与零 Geo 许可雷区**：[scripts/release.py](../scripts/release.py) 扩展扫描所有二进制（含 `mihomo`），若包含 `$HOME/`、`/Users/`、`/private/var/folders/`、任何 `.py`、任何符号链接/setuid 位、或未登记 `.mmdb`/`.dat` 文件立即阻断发布。

### 7.2 主仓库 `LICENSE` 裁决（0.7.0 公开 Tag 前必完成）

当前主仓库为单作者（`Ray-hola`）且在 [README.md](../README.md) 第 375 行标明“当前未指定开源许可证”。随应用包分发 GPLv3 Mihomo 前必须消除“保留所有权利”状态：

| 方案 | 许可证 | 合规评估与裁决 |
| --- | --- | --- |
| **选项 A（推荐）** | `GPL-3.0-only` 或 `GPL-3.0-or-later` | **强烈推荐**。彻底消除捆绑 Mihomo 时 GPLv3 §5 “聚合体 vs 组合作品”的任何争议；与全部已缓存 Rust crates（MIT / Apache-2.0 / Unicode-3.0 / BSL-1.0 / Unlicense）、macOS System Libraries 例外及 Apache-2.0 Santa 独立安装包完全兼容，并防止闭源套壳 |
| **选项 B（可接受备选）** | `Apache-2.0` | 与 GPLv3 单向兼容且含明确专利授权；须严格维持独立子进程聚合边界（仅走 HTTP/SOCKS5/REST API、零链接、独立 Mihomo 许可声明）并保持主仓库源码公开 |
| **选项 C（次选）** | `MIT` | 同选项 B 的聚合边界要求，无显式专利授权 |
| **选项 D（否决）** | 维持未授权（All Rights Reserved） | **硬性否决**。若应用包被认定为组合作品则直接与 GPLv3 §5(c)/§7 冲突 |

发布 0.7.0 公开 Tag 前须：(1) 提交根目录 `LICENSE` 并更新 `README.md:375`；(2) `scripts/release.py:notices()` 覆盖全部 Rust workspace crates（`checks-rs` + `gateway-rs` + `cm-helper`），核验全为 GPLv3 兼容许可且通知文本非空；(3) 将主 `LICENSE` 放入 `Clash Monitor.app/Contents/Resources/Licenses/LICENSE`（**不放入 ZIP 顶层**，原因见 7.4 节）。

### 7.3 GitHub Release 资产与包结构契约

- **GitHub Release 6 组资产（`Ray-hola/clash-monitor`, Tag `v0.7.0`）**：
  1. `Clash-Monitor-0.7.0-macOS-arm64.zip`（轻量版，含 `mihomo`，`<= 64 MiB` 压缩 / `<= 160 MiB` 解压 / `<= 1024` 条目）
  2. `SHA256SUMS.txt`（**严格 1 行**：`<64hex>  Clash-Monitor-0.7.0-macOS-arm64.zip\n`）+ `SHA256SUMS.txt.sig`（沿用 `Sources/release_signers` 公钥、`clash-monitor` 身份、`clash-monitor-release` 命名空间）
  3. `Clash-Monitor-0.7.0-macOS-arm64-Full.zip`（轻量版 + 固定 `santa-2026.11.pkg` + `SantaLicense.txt` + `ThirdPartyLicenses.txt`，预计 ~70–80 MiB，仅手动下载）
  4. `SHA256SUMS-Full.txt`（1 行）+ `SHA256SUMS-Full.txt.sig`
  5. `mihomo-<tag>-<shortsha>-corresponding-source.tar.gz`（GPLv3 §6(d) 完整源码归档）
  6. `SHA256SUMS-Mihomo-Source.txt`（1 行，**必须与 `SHA256SUMS.txt` 分离**）+ `SHA256SUMS-Mihomo-Source.txt.sig`
- **ZIP 顶层结构（严格对齐 0.6.2 `handoff.py:89`）**：根前缀 `Clash-Monitor-0.7.0-macOS-arm64/`；顶层文件**仅允许 4 个精确文件名**（`SOURCE.txt`、`INSTALL.md`、`Rust-Notices.html`、`Third-Party-Notices.txt`，内嵌 Mihomo commit/构建参数/源码说明）；3 个精确 `.app` 名称（`Clash Monitor.app`、`Clash Monitor Checks.app`、`Claude Gateway.app`）及既有 Bundle ID，统一 `CFBundleShortVersionString = 0.7.0`。

### 7.4 0.6.2 → 0.7.0 更新器精确兼容门禁（离线回放必测）

为保证全量存量 0.6.2 安装在发现 0.7.0 时**不报异常错误、不中断现有保护、不陷入重试死循环**，必须遵守以下 5 项非显而易见的 0.6.2 代码不变式：

| 0.6.2 校验关口 | 精确源码要求 | 0.7.0 满足策略与预期结果 |
| --- | --- | --- |
| **1. 版本发现** | [desktop_update.py:98-123](../Sources/desktop_update.py) 读 `/releases/latest` | 所有 RC 测试版务必标记 `prerelease: true`（0.6.2 自动忽略）；仅正式 `v0.7.0` 解除预发布 |
| **2. 清单与验签** | [delivery.py:74-96](../Sources/delivery.py) 要求 `SHA256SUMS.txt <= 1024 B` 且严格单行正则 | Mihomo 源码哈希独立存放在 `SHA256SUMS-Mihomo-Source.txt`，不污染主清单 → **PASS** |
| **3. 下载与解包上限** | `delivery.py:25` 限 `<= 64 MiB`；[handoff.py:77-91](../Sources/handoff.py) 限 `<= 160 MiB`、`<= 1024` 条目、零 symlink/setuid、仅 4 个顶层文件 | 裁减 Geo DB 后轻量 ZIP ~13–22 MiB / 解压 ~40–65 MiB / ~60–100 条目；不新增顶层 `LICENSE` → **PASS** |
| **4. 三包签名核验** | [monitor_retention.py:14-37](../scripts/monitor_retention.py) 查 3 个精确包名/ID/主程序、`CFBundleShortVersionString == 0.7.0`、`codesign --verify --deep --strict` | `mihomo` 放 `Contents/Helpers/mihomo` 单独签名后整包深签 → **PASS** |
| **5. 常驻指纹拦截** | `handoff.py:64-71, 133-134` 读取 `*.py`（0.7.0 为空）+ **4 个硬编码必存在路径**（`Resources/release_signers`、`Resources/Claude Code.command`、`MacOS/cfc-checks`、`Frameworks/CMStatus.dylib`） | 保留这 4 个路径（其中 `Claude Code.command` 改为零 Python `#!/bin/sh` 转发 `../MacOS/cfc-cli`），确保 `fingerprint()` 不抛 `FileNotFoundError`/`CalledProcessError`，而是干净命中 `handoff.py:133` 提示 **「新版涉及常驻保护组件，请在方便中断时手动升级。现有连接未变」**，清理 `.handoff-*` 并记录 `attempt = '0.7.0'` 止住重试 |

> **0.7.0 自身原生更新器指纹前向契约**：0.7.0 Rust 更新器计算常驻指纹时必须覆盖 `cfc-gateway`、`cfc-checks`、`cm-helper`、`cfc-cli`、`Helpers/mihomo`、`CMStatus.dylib`、`release_signers`、`Claude Code.command` 及任何附带 Geo 桩，确保 0.7.x 仅对纯 UI/资源执行热切换。

---

## 8. M1 Rust `PolicyEngine` 确定性状态机规格与虚拟时钟契约

### 8.1 纯状态机与整数纳秒虚拟时钟原则

`gateway-rs/src/policy.rs` 将 0.6.2 中分散于 [Sources/guard.py](../Sources/guard.py)（`Gate` + `Application`）、[Sources/vpn_check.py](../Sources/vpn_check.py)、[Sources/firewall_watch.py](../Sources/firewall_watch.py)、[Sources/health_probe.py](../Sources/health_probe.py) 与 [Sources/failover.py](../Sources/failover.py) 的放行决策收口为**纯同步、零 I/O、零 `.await`** 的确定性状态机：

- **纯函数入口**：`PolicyEngine::new(config) -> Self`（启动即默认阻断 `ready = false, permitted = false`，初始 `generation = 0`，严格对齐 `Sources/guard.py:390`）；`PolicyEngine::step_ns(&mut self, now: MonotonicNs, event: Event) -> DecisionSnapshot`（及便捷 f64 包装 `step()`，纯同步零 I/O、零 `.await`）。
- **精确整数纳秒消灭浮点漂移**：实测 Python 3.9 下 `1000.3 - 1000.1 == 0.1999999999999318 < 0.20` 误判为 `True`。Rust 内部全面采用 `type MonotonicNs = u64` 与 `Option<MonotonicNs>`（消除 `0.0` 哨兵），在 `== 200_000_000 ns` 处严格 fail-closed。
- **原子清除 `probe_deadline` 与 `healthy()`**：在单次 `step()` 内同步完成，消除 async Rust 跨 `.await` 的撤销竞态窗口。
- **内置活跃连接追踪**：`PolicyState` 直接持有 `active_connections: BTreeMap<u64, u64>`（`conn_id -> conn_gen`），完整复现 `exit_unavailable()` 的幂等守卫（已断网且无活跃连接/探测截止时不递增 `generation`，避免工作池抖动）并直接计算每条连接的 `StreamAction`（`Forward | Pause | Close`）。

### 8.2 精确时间常量表与核心状态变量

| 常量（`gateway-rs/src/policy.rs`） | 精确值 | 0.6.2 来源 |
| --- | --- | --- |
| `EXTERNAL_UPSTREAM_PORT` / `MANAGED_UPSTREAM_PORT` | `7893` / `17893` | `guard.py` / `managed_mihomo.py` |
| `TUN_LEASE_NS` | `2_000_000_000`（`2.0s`） | `guard.py::TUN_LEASE` |
| `AUDIT_INTERVAL_NS` / `AUDIT_LEASE_NS` | `750_000_000`（`0.75s`） / `2_500_000_000`（`2.5s`） | `firewall_watch.py::INTERVAL / LEASE` |
| `RECHECK_LIMIT_NS` / `EXIT_WAIT_LIMIT_NS` | `200_000_000`（`0.20s`） / `120_000_000`（`0.12s`） | `firewall_watch.py::RECHECK_LIMIT / EXIT_WAIT_LIMIT` |
| `VPN_LEASE_NS` / `VPN_INTERVAL_NS` / `VPN_RETRY_INTERVAL_NS` | `45s` / `8s` / `1s`（`VPN_MAX_ATTEMPTS = 2`，`VPN_RPC_TIMEOUT = 13s`） | `vpn_check.py` |
| `PROXY_LEASE_NS` / `ENTRY_PROBE_TIMEOUT_NS` | `9_000_000_000`（`9.0s`） / `2_000_000_000`（`2.0s`） | `guard.py` |
| `HEALTH_RPC_TIMEOUT_EXTERNAL_NS` / `MANAGED_NS` | `5s`（冷启/重试 `8s`） / `9s` | `health_probe.py::rpc_timeout` |
| `PROBE_CYCLE_BUDGET_NS` / `MANAGED_PROBE_CYCLE_BUDGET_NS` | `15s`（`2*(2+5)+1`） / `23s`（`2*(2+9)+1`） | `guard.py` |
| `MANAGED_GENERATION_LEASE_NS` | `3_000_000_000`（`3.0s`） | `managed_mihomo.py::generation()` |
| `RECOVERY_WAIT_NS` / `MAX_PENDING` / `RECOVERY_GOOD_THRESHOLD` | `120s` / `128` / `2` | `guard.py` |
| `RECHECK_POOL_COOLDOWN_NS` | `30_000_000_000`（`30.0s`） | `guard.py::recheck_pool` |
| 轮询周期（Idle / Recovery / StaleYield / Status / TUN / RouteWatch） | `2.0s` / `0.5s` / `0.1s` / `0.5s` / `0.5s` / `1.0s` | `guard.py` |
| `EXIT_BACKOFF` | 源 `["Mullvad", "Cloudflare (Claude)", "IPinfo"]`；`strikes = min(5, prev + 1)`；`delay_s = min(900, max(60 << (strikes - 1), retry_after_int))` | `vpn_check.py` |

核心 `PolicyState` 状态组包括：配置标志（`upstream_port`、`managed_selected`、`require_tun`/`vpn`/`audit`、`route_pin`、`santa_required`）、门控核心（`ready`、`manual`、`closed`、`generation`、`last_success`、`probe_deadline`、`last_reason`、`active_connections`）、TUN/托管代次（`tun_ok`/`tun_checked`/`tun_device`、`managed_epoch`/`live_managed_epoch`）、VPN/出口（`vpn_ok`/`vpn_checked`/`vpn_result_retryable`/`vpn_context`/`vpn_attempts`/`exit_backoff`）、审计与暂停（`firewall_ok`/`audit_stamp`/`audit_count`/`audit_pause`/`santa_state`/`claude_updates`）以及探测/故障转移（`good`、`in_flight_proxy_cycle`、`proxy_retry_grace`、`route_view`、`rechecking`、`next_recheck`）。

### 8.3 20 条严格不等式边界谓词（`<` vs `<=` vs `>=`）

所有差值运算必须先检查 `now >= t`（时钟回拨或未来时间戳一律 fail-closed）：

| # | 谓词 | 精确判定（严格边界标注） |
| --- | --- | --- |
| 1 | `tun_current(now)` | `!require_tun \|\| (tun_ok && now >= t && now - t < 2.0s)`（**严格 `<`**，`== 2.0s` 过期） |
| 2 | `vpn_current(now)` | `!require_vpn \|\| (vpn_ok && now >= t && now - t < 45.0s)`（**严格 `<`**） |
| 3 | `proxy_current(now)` | `now < max(last_success + 9.0s, probe_deadline)`（**严格 `<`**） |
| 4 | `audit_sample_valid(s, now)` | `checked` 为有限非布尔数且 `now >= checked && now - checked < 2.5s`（**含 `>= 0`** 拒未来时间，**严格 `< 2.5s`**） |
| 5 | `audit_current(now)` | `firewall_ok && now >= audit_stamp && now - audit_stamp < 2.5s` |
| 6 | `managed_epoch_current(now)` | `!managed_selected \|\| (managed_epoch.is_some() && live_managed_epoch == managed_epoch && now >= obs && now - obs < 3.0s)` |
| 7 | `backend_current(now)` | `!rechecking && (!require_audit \|\| audit_current(now)) && managed_epoch_current(now)` |
| 8 | `backend_available(now)` | `!rechecking && backend_current(now)` |
| 9 | `permitted(now)` | `ready && !manual && !closed && audit_pause.is_none() && proxy_current(now) && tun_current(now) && vpn_current(now) && backend_current(now)` |
| 10 | `probe_current(now, gen)` | `gen == generation && tun_current(now) && vpn_current(now) && backend_available(now)`（**刻意不查** `proxy_current` 与 `audit_pause`，与 `guard.py` 一致） |
| 11 | `audit_pause` 进入 | `!ok && recheck_ps && permitted(now) && checked > audit_stamp && now >= checked && now - checked < 0.20s`（不推进 `audit_stamp` 与 `generation`；暂停期间重复 `recheck_ps` 因 `permitted()==false` 直接硬阻断） |
| 12 | `audit_pause` 恢复 | `ok && now < pause.deadline && checked > pause.checked && checked > audit_stamp && tun_current && vpn_current && proxy_current && backend_available`（**严格 `< deadline`** 且 **严格 `> pause.checked`**，且暂停前 `audit_stamp` 仍 `< 2.5s`） |
| 13 | `audit_sample(ok=true)` 单调性 | 拒绝 `count < 0` 或 `checked <= audit_stamp`（**严格 `>`**）；非复核 `ok=false` 推进 `audit_stamp = max(audit_stamp, checked)` 防旧成功覆写 |
| 14 | 离线恢复门槛 | `good >= 2`（**含 `>= 2`**），且须满足 `firewall_ok && !vpn_result_retryable` |
| 15 | VPN 重试耗尽 | `vpn_attempts >= 2`（仅当精确 5 项报告、仅 `exit` 失败且 `exit.state == "unavailable"` 时允许第 1 次保旧租约不续期并清 `good = 0`；硬性不安全报告跳过二次 `checked_entry` 立即阻断并清 `probe_deadline`） |
| 16 | `recheck_pool` 冷却 | `now < next_recheck`（**严格 `< 30.0s`** 拒绝，`== 30.0s` 放行）；仅允许在 `!ready && !manual && !closed && tun_current && upstream_port == 7893 && !managed_selected && audit_current && (!santa_required \|\| santa_ok) && route_pin && route_view && !rechecking` 下触发，先置 `rechecking = true` 再发出 Effect |
| 17 | 等待队列边界 | `pending_count >= 128` 立即拒绝；单连接 `now >= start + 120.0s` 超时 |
| 18 | `ExitBackoff` 生效 | `until > now`（**严格 `>`**，`== until` 清除） |
| 19 | `failover::transport_failure` | `count(kind ∈ {timeout, connect_or_tls}) >= 2` 且全员 `kind ∈ {timeout, connect_or_tls, rate_limited_skip}` |
| 20 | `failover::describe` 成员数 | `2 <= members.len() <= 8`（闭区间） |

- **`Tick` 严格检查序**：(1) 先处理到期的 `AuditPauseTimeout`（`now >= pause.deadline`）与 `ProxyRetryGraceExpired`（`now >= grace.until`）；(2) 看门狗先查 `audit_current` 过期 → `audit_failed`，再在 `ready` 状态下按 `if / elif / elif` 依次检查 `tun_current`、`vpn_current`、`proxy_current` 过期 → `invalidate_path`。
- **关键事件与 `Effect` 拆分**：`VpnCycle`（`Start`/`PreRoute`/`ProbeDone`/`PostRoute`）与 `ProxyCycle`（`Start`/`Attempt`/`Timeout`/`Finish`/`GraceExpired`）拆为细粒度事件以精确回放中途交错；`Effect` 包含 `CloseConnections{up_to_generation}`、`PauseConnections`、`ResumeConnections`、`NotifyAvailable`（**仅在 `permitted(now) == true` 时发出**，收紧 0.6.2 无条件唤醒）、`ClearAvailable`、`WakeVpn`、`ScheduleTimer`/`CancelTimer`、`KillHealthWorker`/`KillVpnWorker`、`TriggerRecheckPool`、`PersistManualMarker`、`StartProxyAttempt`、`EmitInfo`。
- **手动断网绝对优先**：`set_manual(true)` 与 `set_manual(false)` 均置 `good = 0` 并调用 `block()`（递增 `generation`，解除手动断网绝不直接放行）；`manual == true` 时任何健康/TUN/VPN/审计成功事件均不能令 `permitted()` 为真。
- **HTTPS 重试范围锁定**：仅 `tls_timeout || request_timeout || rpc_timeout` 可在「本轮开始已放行 + 路径未变」条件下重试 1 次（设 `probe_deadline = t_start + budget`，15s 外部 / 23s 内置）；双次超时仅守旧 `last_success + 9.0s` 不续期；`connection`/`http_status`/`oversize`/入口错误立即 fail-closed。
- **0.6.2 已知差异记录**：`guard.py` 中 `Gate.update_tun(False)` 在 `require_tun && ready && !tun_current()` 时会调用两次 `block()` 使 `generation += 2`；M1 对照模式需显式对齐或在差异表登记，绝不静默漂移。

### 8.4 `tests/compare_gateway.py` 共享回放 Schema 与零差异门槛

- **Fixture JSON（`tests/fixtures/gateway/*.json`）**：含 `schema_version: 1`、`suite`、`description` 与 `scenarios[{id, description, mode, initial{manual, require_tun, require_vpn, require_audit, santa_required, route_pin}, steps[{t, event, payload, expect}]}]`（所有场景时间戳 `t >= 1000.0`，避免与 Python `0.0` 哨兵撞车；M1 已覆盖 `core_leases.json`、`retry_and_exit.json`、`route_and_audit.json` 与 `failover_and_diagnostics.json`）。
- **规范对比命令与 Verdict 字段**：`cfc-gateway replay <fixture.json>`（同时支持单场景 `ReplayFixture`）输出每步 `DecisionSnapshot`，由 `tests/compare_gateway.py` 与真实 0.6.2 `Sources/guard.py` + `Sources/vpn_check.py` 逐步骤全量比对 `VERDICT_FIELDS = (permitted, ready, manual, audit_paused, tun_current, vpn_current, proxy_current, audit_current, generation, generation_changed, connections_closed)` 并核验期望 `reason`（M2/M3 流级转发与调度效应在此核心决策快照上扩展）。
- **偏差分类与准入红线**：Python 参照统一绑定虚拟单调时钟（`time.monotonic`、`time.time`、`firewall_watch.now` 指向每步 `t`）并安装零 socket / 零 subprocess 绊线；`compare_gateway.py` 同时校验编译产物新于 `gateway-rs/src/*.rs` 且无重复场景 ID，将任何偏差严格归类为 `false_allow`（漏阻断）、`unexplained_block_diff`（误断开）与 `other_diff`。**要求三类差异全为 0 且双引擎期望 100% 通过**方可进入 M2。（注：IEEE-754 `1000.1 -> 1000.3` 浮点舍入陷阱因 Python `f64` 原生精度特性在 `gateway-rs/src/policy.rs` 独立单测中固定验证。）

---

## 9. M2 Tokio 转发核心与取消安全工程规范

完全基于 `checks-rs/Cargo.lock` 已离线缓存的 `tokio 1.50.0`、`httparse 1.10.1`、`base64 0.22.1`、`libc 0.2.183`、`serde 1.0.228`、`serde_json 1.0.149` 实现。

### 9.1 线性化撤销围栏（Linearizable Revocation Fence）

为杜绝多线程 Tokio worker 上“先查 `permitted()`、后执行 `try_write` 期间被 `block()` 撤销”的 TOCTOU 写后竞态，同时避免写者被 128 路高并发读者饿死：

1. **双层同步结构（统一 `CLOCK_MONOTONIC` 休眠安全时钟）**：
   - `FenceState { phase: FencePhase, generation: u64, valid_until_ns: MonotonicNs, pause_deadline_ns: Option<MonotonicNs>, upstream: Arc<UpstreamTarget> }` 由 `std::sync::RwLock<FenceState>` 保护（其中 `MonotonicNs = u64` 严格读取自 `libc::clock_gettime(libc::CLOCK_MONOTONIC)`，**严禁使用在 macOS 休眠期间暂停计时的 `std::time::Instant` / `CLOCK_UPTIME_RAW`**）；
   - 配套无锁 `packed_gate: AtomicU64`（编码 `(generation << 2) | phase_bits`）。
2. **撤销线性化顺序**：`block()` / `enter_audit_pause()` **先**以 `Ordering::Release` 翻转 `packed_gate`，再获取 `fence.write()` 更新状态。新到达的读者在 `Ordering::Acquire` 快检即刻退出而不争抢读锁，使 `fence.write()` 最坏等待严格收敛于**已在执行的非阻塞回环 `write(2)` 系统调用**。
3. **编译期杜绝跨 `.await` 持锁**：`std::sync::RwLockReadGuard` 为 `!Send`，所有 `tokio::spawn` 任务均要求 `Send`，一旦误将锁跨 `.await` 直接编译失败。
4. **受控非阻塞写入辅助**：`Gate::fenced_try_write(conn_gen, now_ns, dst, slice)` 与 `Gate::fenced_shutdown_write(conn_gen, now_ns, dst)` 在单次 `fence.read()` 内完成 `phase == Permitted && generation == conn_gen && now_ns < valid_until_ns`（实时对比 `CLOCK_MONOTONIC`，macOS 休眠 `>= 2.5s` 唤醒首写即刻失效，无需等待异步 tick）并直接调用非阻塞 `dst.try_write(slice)` / `libc::shutdown(fd, SHUT_WR)`，按实际内核接收字节数 `n` 累加 `upload_bytes`/`download_bytes`，返回前释放读锁。由此确立严格 happens-before：**`block()` 返回后，用户态新增写入严格为 0**（验收同时单独记录撤销前已提交给内核 socket 缓冲区的在途字节）。

### 9.2 水平触发 `watch<WatchState>` 与单一看门狗

- 使用单一 `tokio::sync::watch::Sender<WatchState>`（`Blocked{generation} | AuditPaused{generation, pause_id, deadline_ns} | Permitted{generation} | Closed`），**仅在阶段或 `generation` 变迁时广播**。
- 例行 `0.5s`/`0.75s`/`2s` 续租仅更新 `FenceState::valid_until_ns` 并通知**单一** Gate 截止时间看门狗任务（`deadline_notify: Notify`，结合 `CLOCK_MONOTONIC` 重算剩余时长与系统唤醒事件，到期立即 `block_if_generation`），消除 0.6.2 的 `1s` 等待轮询与 `500ms` 截止滞后，实现稳态下活跃/等待连接 **0 空闲唤醒**。

### 9.3 取消安全的双向转发状态机（严禁 `write_all` / `copy_bidirectional`）

`AsyncWriteExt::write_all` 与 `tokio::io::copy_bidirectional` 在被 `tokio::select!` 取消时会丢失部分写入偏移，在 `audit_pause` 恢复后导致重发或字节损坏。M2 强制采用显式偏移状态机：

- **单任务双方向**：每条连接仅开 1 个 Tokio 任务，通过零分配借用的 `TcpStream::split()` 并发驱动上下行；64 KiB 缓冲 `Box<[u8; 65536]>` **仅在准入且连通上游后分配**（等待队列零大缓冲占用）。
- **显式状态与偏移**：每方向维护 `PumpState { NeedRead, NeedWrite, NeedHalfClose }` 与 `(pos: usize, len: usize)`，`tokio::select! { biased; }` 仅等待取消安全 Future（`watch_rx.changed()`、`src.readable()`、`dst.writable()`、暂停期 `clock.sleep_until(pause_deadline)`）；仅当 `fenced_try_write` 返回 `Written(n)` 时才推进 `pos += n`。
- **退出语义分离**：干净 `Eof` 经 `fenced_shutdown_write` 保留 HTTP 半关闭；单连接读写错误/客户端 `RST` 仅关闭该连接（不撤销 `Gate`）；`Revoked`/`Expired` 立即终止对向并关闭双端套接字。

### 9.4 等待队列、同批路由合并与 Layer-2 握手集成

- **等待队列（128 / 120s）与死连接回收**：`pending_sem: Arc<Semaphore>`（128 配额），`accept()` 非阻塞 `try_acquire_owned()`，第 129 条连接立刻 EOF 关闭（遇 `EMFILE`/`ENFILE` 退避而不崩）。`wait_until_permitted` 固定 `120s` 截止时间并同时监听 `client.readable()`：懒预读至 `MAX_PREBUF = 16 KiB`（全队列最坏 `<= 2 MiB`，准入前绝不解析字节），客户端提前关闭或 RST 时立刻回收配额，避免死标签页占坑 120s。
- **仅同批合并的路由准入（`RouteAdmissionCoalescer`）**：`next_batch: std::sync::Mutex<Option<watch::Receiver<Option<AdmissionVerdict>>>>`（仅持锁 ~100ns，不跨 `.await`）配合独立串行 runner 持有 `tokio::sync::Mutex<()>`。Runner 在开始实时 `checked_entry()`（2s 上限）**之前**将 `next_batch` 置 `None`，确保：(1) 同时唤醒的 50 条连接合并为 1 次控制器读取；(2) 读取开始后到达的第 51 条连接必发新一轮读取（零定时缓存）；(3) 单条等待连接取消不会中止同批其他连接。
- **Layer-2 上游连接与认证握手（`UpstreamAuth`）**：
  - 准入通过后**先**拨号固定回环上游（`127.0.0.1:7893` 或 `17893`），失败立即 `block_if_generation(conn_gen, ...)`（保留 0.6.2 死上游快失败且防旧代次误杀新代次），永不尝试其他端口或直连。
  - **外部模式（`7893`）**：`UpstreamAuth::None`，零拷贝式透明转发（含 `prebuf` 优先排空）。
  - **内置模式（`17893`）**：`UpstreamAuth::LocalProxy(Arc<SecretCredentials>)`（自定义脱敏 `Debug` + `Drop` 易失清零），执行 `run_layer2_handshake`（全部读写经过同一 `audit_pause` 与 `fenced_try_write` 围栏）：
    1. **HTTP `CONNECT`**（主力路径）：`httparse` 严格解析（`<= 16 KiB`、64 头上限、严格 CRLF），剥离客户端 `Proxy-Authorization`，拒绝 `Content-Length`/`Transfer-Encoding`，按第 2.2 节经 RFC 1929 SOCKS5（`ATYP=0x03`）或注入 Layer-2 `Proxy-Authorization` 建隧，绝不向客户端透传 `407`/`Proxy-Authenticate`，`2xx` 后切入原始受控转发；
    2. **SOCKS5**：客户端无认证 `0x00` 桥接至强制上游 RFC 1929 `0x02`，若 Mihomo 竟接受 `0x00` 或非 `CMD == 0x01 CONNECT` 立即 fail-closed，网关零 DNS 解析；
    3. **明文 HTTP 绝对 URI**：默认按第 2.2 节返回 `405`（`CONNECT`-only）；若 M2b 实测证实存在不可避免的明文依赖，仅启用受限单请求模式——拒 origin-form `/path`、拒双重 `CL+TE`/冲突 `CL`、剥离客户端认证头与 `Keep-Alive`、强制注入 `Connection: close` + `Proxy-Connection: close`、按 `CL`（无体方法为 `0`）封顶上传后半关闭并验证 Mihomo 向源站剥离了 `Proxy-Authorization`；未知首字节 0 字节发送即拒绝。
- **性能与稳定性门禁**：用 `tokio::time::pause()` 虚拟时钟验证全部租约边界与部分写入期 `audit_pause` 恢复后双向 SHA-256 100% 一致；128 并发满载撤销后用户态增量写为 0；72 小时浸泡测试无泄漏，高并发准入 P95 降低 `>= 30%`、空闲唤醒减少 `>= 25%`（严禁靠放宽检测频率达标）。

---

## 10. 0.7.0 最小化 SwiftUI「代理」页面与 `console-v2.sock` 协议契约

### 10.1 界面布局、分区规格与 0.7.0 严格范围裁切

新增 `Sources/ProxyView.swift` 并在 [Sources/ConsoleView.swift](../Sources/ConsoleView.swift) 的 `ConsolePage` 枚举中增加 `case proxy = "代理"`（符号 `arrow.triangle.swap`，位于侧栏「控制台」分组 `.protection` 正下方）。保持纯 **macOS 13.0+** SwiftUI API（`ObservableObject`/`@Published`、`ScrollView`、`Picker`、`Toggle`、`DisclosureGroup`、`.sheet`、`.confirmationDialog`、`NSOpenPanel`），严格复用 `ConsoleLayout`（`contentWidth: 1040`、`gutter: 34`、`sectionGap: 36`、`.pageMargins()`、`Ink` 青绿配色，无厚重卡片边框与图表）。非 `.proxy` 页面保留顶栏 `ProxyDetails` 紧凑浮窗并增加「管理代理…」跳转按钮。

`ProxyPage` 固定为 **5 个平铺留白分区**：
1. **模式与保护边界**：显示当前模式（`外部 Clash Verge · TUN` 默认 vs `内置 Mihomo · 应用专用（实验性）`），诚实明示内置模式未开系统 TUN 且不拦截 `mDNSResponder`/`trustd`/ICMP，摘要展示当前引导 DNS 策略，切换模式经 `.confirmationDialog` 二次确认。
2. **当前路径与放行证据**：展示当前入口组 → 叶子节点、协议、`自动切换`/`固定节点` 状态、备用节点摘要（主节点可用但无已确认备用时必须显示精确文案 **「当前节点可用，暂无可确认的备用节点」**）、4 项实时剩余租约倒计时；非放行态下分离展示「阻断原因」与「恢复前还需通过」清单。
3. **代理节点与单节点测速**：当入口组多于 1 个时提供选择器；扁平 `Divider` 分隔行（9pt 垂直内边距对齐 `ApplicationRow`），显示脱敏节点名、协议、IP/域名提示（绝不展示 UUID/密码/Reality 密钥）、单节点「测速」按钮（`ms`/`未响应`/`待测` + 3s 冷却）与「切换」/「已选」按钮；外部共享组强制只读并明示原因。
4. **可信自动切换组**：状态标识（`已信任` / `配置已变更 · 待复核` / `未登记` / `仅观察（共享组）` / `不可用`）、成员优先级序列、固定 `test_url`、截断版 Config Digest V2、冷却/路由说明，及绑定 `expected_digest` 的「确认并信任当前自动组…」/「撤销信任…」确认框。
5. **内置本地配置与回滚**：当前与上一份已验证快照摘要及引导 DNS 策略；「导入配置…」打开 `ProxyImportSheet`，**仅含两个离线标签页**（`本地 YAML 文件` + 可选一次性显式读取本机 Verge；`粘贴节点链接` 仅限 `vless://`/`trojan://`），走「两步预览（含逐条拒绝原因与引导 DNS 选择）→ 确认提交」；「回滚配置…」弹出目标快照明细确认。

- **0.7.0 严格裁剪红线**：
  - **推迟至 0.8.0**：远程订阅 URL 导入（向 `proxy.import_preview` 传入 `http(s)://` 必须稳定返回 `E_SUBSCRIPTION_UNSUPPORTED_IN_0_7`）、定时自动刷新、订阅差异审核 UI、可用率/延迟历史折线图、更多代理协议、WebKit 检测页原生化、物理磁盘路径更名。
  - **永久排除**：Mihomo 内核版本下载/切换器、Clash 规则/Geo 编辑器、宿主机系统代理开关、任意脚本执行。

### 10.2 `console-v2.sock` 传输、双向鉴权与 0.6.2 共存机制

彻底退役 [Sources/resident.py](../Sources/resident.py)（移除 `--attach` Python 桥接与 `/bin/ps` 派生），改由 [Sources/App.swift](../Sources/App.swift) 的原生 POSIX `ControlSocketClient` 直连 Rust `gateway-rs/src/console.rs`：

- **单网关互斥与平滑切换**：`cfc-gateway` 沿用 0.6.2 的独占文件锁 `~/Library/Application Support/ClashForClaude/guard.lock`（`O_CREAT|O_NOFOLLOW|O_RDWR`、`0o600`、`flock(LOCK_EX|LOCK_NB)`），但监听全新 `console-v2.sock`（`0o600` 位于 `0o700` 支持目录）。当 0.6.2 持有 `guard.lock` + `console-v1.sock` 时，0.7.0 控制台识别旧锁进入引导切换态，既不杀旧网关也不双开冲突。
- **双向对端鉴权（零子进程）**：客户端与服务端均校验 `getpeereid`（`uid == getuid()`、`gid == getgid()`、`gid != 60000 + uid`）、`getsockopt(SOL_LOCAL, LOCAL_PEERTOKEN)`（`audit_token_t` 彻底消除 PID 复用 TOCTOU）、`proc_pidpath` 匹配同包兄弟可执行文件（`ClashForClaude` ↔ `cfc-gateway`），以及 `SecCodeCopyGuestWithAttributes(kSecGuestAttributeAudit)` 校验代码签名。
- **帧限额与背压**：NDJSON UTF-8（每条消息含 `"v": 2`，Rust 侧 `#[serde(deny_unknown_fields)]`）；最多 4 个并发控制台客户端、每客户端 256 KiB 写缓冲、64 条有界命令队列、启动 20s 无控制台接入即退出；常规请求行 `<= 8 KiB`、`proxy.import_preview` 单行 `<= 768 KiB`（解码体 `<= 512 KiB`）、服务端广播行 `<= 256 KiB`。
- **握手与关联应答**：客户端发 `{"v":2,"id":1,"action":"hello","console_version":"0.7.0","capabilities":["proxy-v1"]}`；服务端回 `{"v":2,"event":"attached","protocol":2,"session_id":"<32-hex>","gateway_version":"0.7.0","gateway_pid":...,"experimental_builtin_allowed":true,"dns_capture_verified":false}`。请求 `id: u64` 严格递增，服务端返回 `event: "reply"` 关联 `id`；所有变更命令必须携带 `session_id` 与乐观并发前置条件。

### 10.3 轻量广播 + 8 条 Proxy RPC 契约与错误码

- **500ms 轻量状态广播**：保留全部 0.6.2 顶层字段，新增约 `600 B` 的 `status.proxy` 摘要对象（`mode`、`mode_experimental`、`builtin_available`、`builtin_configured`、`dns_capture_verified`、`dns_boundary_note`、`dns_bootstrap_policy`、`generation`、`groups_revision`、`controller_ok`、`upstream_port`、`entry_group`、`active_leaf`、`active_protocol`、`selection_mode`、`backup_summary`、`backup_healthy_count`/`total_count`、`leases`、`block_reason`、`pending_checks`、`failover{state,group,fallback_group,digest_v2,enrolled_digest_v2,test_url,rechecking,last_recheck_ts,next_recheck_in_ms,note}`、`config{active_*,rollback_available,previous_*}`）。仅当 `ProxyPage` 打开或 `groups_revision` 递增时按需调用 `proxy.list`，严禁 500ms 全量推送节点列表。

| 命令（`action`） | 类型与前置条件 | 关键行为、安全屏障与返回（零凭据） |
| --- | --- | --- |
| `proxy.list` | 只读 | 返回 `{mode, generation, groups_revision, editable, readonly_reason, groups:[...members{name,kind,type,server_hint,host_kind,tls,probe}]}`，严禁输出 `uuid`/`password`/`reality-opts` |
| `proxy.set_mode` | 变更（`session_id`, `expected_generation`, `mode`, `acknowledge_experimental`） | 先执行 `invalidate_path` 阻断，持久化显式模式至 `proxy-mode.json`，协调 `cm-helper` 启停；永不清除 `manual` 标志 |
| `proxy.select` | 变更（`session_id`, `expected_generation`, `group`, `node`） | 校验选择器隔离（共享组返 `E_GROUP_UNSHARED`）与干跑 `validate_entry`，先 `invalidate_path` 再写控制器；记录 `selection_mode: "manual"`（避免自动切换与用户手选打架） |
| `proxy.probe_delay` | 主动只读（`session_id`, `node`） | 仅测已校验叶子 `/proxies/<leaf>/delay` + 服务端固定 `TEST_URLS`（`3500ms`/`expected=204`/4s 上限/1 并发/3s 冷却）；不影响任何放行状态或租约 |
| `proxy.trust_failover` | 变更（`session_id`, `expected_generation`, `expected_digest`） | 重算 Config Digest V2 与隔离白名单，匹配 `expected_digest` 后原子写入对应模式 Pin（`fallback-v2.sha256` 或 `managed-fallback-v2.sha256`） |
| `proxy.revoke_failover_trust` | 变更（`session_id`, `expected_generation`） | 移除当前模式 Pin 文件并返回更新后的 `failover` 视图 |
| `proxy.import_preview` / `proxy.import_commit` | 两阶段（Preview 限 `768 KiB` 行 / Commit 限 `8 KiB` + `preview_token` + `expected_digest`） | Preview 纯 Rust 解析本地 YAML/`vless://`/`trojan://`/一次性读 Verge（拒 `http(s)://` 订阅与不安全字段），内存暂存至多 2 份 `120s` 一次性 `preview_token`（释放即清零）；Commit 留存当前+前 1 份 `0o600` 快照，若内置模式活跃则先 `invalidate_path` 再经 `helper.sock` 传输规范 JSON 字节给 `cm-helper` 重检重载 |
| `proxy.rollback_info` / `proxy.rollback` | 只读 / 变更（`session_id`, `expected_generation`, `snapshot_id`, `expected_digest`） | 核验上一份快照与 Digest V2 后原子回切，经 `helper.sock` 字节流重载内置内核；绝不恢复历史放行结论，摘要变化时提示复核自动组 |

- **标准错误码（16 项）**：`E_UNAUTHORIZED`、`E_FRAME_TOO_LARGE`、`E_UNKNOWN_ACTION`、`E_STALE_GENERATION`、`E_DIGEST_MISMATCH`、`E_PREVIEW_EXPIRED`、`E_SUBSCRIPTION_UNSUPPORTED_IN_0_7`、`E_UNSUPPORTED_PROTOCOL`、`E_DNS_BOOTSTRAP_REQUIRED`、`E_GROUP_UNSHARED`、`E_INVALID_NODE`、`E_RATE_LIMITED`、`E_NO_BUILTIN_CONFIG`、`E_BINARY_UNTRUSTED`、`E_NO_ROLLBACK_SNAPSHOT`、`E_HELPER_REJECTED`。

### 10.4 `App.swift` 与 `Setup.swift` 零解释器改造契约

- **[Sources/App.swift](../Sources/App.swift)**：将 `/usr/bin/python3 guard.py --attach` 替换为直连 `console-v2.sock` 的 `ControlSocketClient`（若 `guard.lock` 空闲则启动 `Contents/MacOS/cfc-gateway --service`）；新增 `GuardModel.request(_ action:, payload:) async throws`（按 `id` 关联 continuation，10s/15s 超时）；移除 `processPendingLaunch` 中基于 `chromiumInstalled && !managed` 的隐式托管分支。
- **[Sources/Setup.swift](../Sources/Setup.swift) 与 [Sources/ConsoleView.swift](../Sources/ConsoleView.swift)**：删除 `SetupState.runtimeAvailable()` 中对 `/usr/bin/xcode-select -p` 与 `/usr/bin/python3` 的检测，同步移除 `ConsoleView.swift` 中的 `.tools` 开发者工具安装动作，改为检测包内原生组件（`cfc-gateway`、`cfc-checks`、`cm-helper`、`CMStatus.dylib`）；删除 `verifyInstaller(_:)` 对 Python `delivery.verify_santa` 的调用，改为原生 Swift/Rust SHA-256 + `SecStaticCode`/`pkgutil` 核验；移除 `"ruby"` 错误分支；为选择内置模式但尚未导入本地配置的用户新增 `.openProxy` 引导动作。

---

## 11. 分阶段落地索引与全局阻断红线

| 阶段 | 承接的 M-1 裁决章节 | 进入下一阶段的硬性准入条件（一票否决） |
| --- | --- | --- |
| **M-1 实测与冻结合规** | 第 1、4、6、7 节 | `status.c` `cm_owns_listener` 全量单测通过且中位 `< 100µs`；Geo 裁剪四变体离线矩阵定案（含 V3 负对照）；主仓库 `LICENSE` 落盘；Gate 1 全部项通过并产出 `docs/benchmarks/m1-dns-isolation-0.7.0.json` |
| **M1 决策对照** | 第 5、8 节 | `gateway-rs/src/policy.rs` + `BudgetedCanonicalSeed` + Config Digest V2 离线编译通过；`tests/compare_gateway.py` 跨 Python/Rust 回放 0 漏阻断、0 误断开、0 旧代次复活 |
| **M2 Tokio 转发核心** | 第 2、9 节 | 128 路满载撤销后用户态增量写为 0；部分写入期 `audit_pause` 双向 SHA-256 100% 一致；128/120s 队列与死连接回收、同批路由合并、Layer-2 认证矩阵全部通过；0.6.2 现有全量测试 100% 绿 |
| **M2b 内置 Mihomo 与 `saphyr-parser`** | 第 2、5、6 节 | 完成 `serde_yaml` → `saphyr-parser` 替换且 `cm-helper` 依赖树 0 YAML；实机真核验证 VLESS+Trojan、17893 认证拒未授权连接、Tier 1 零 DNS、Tier 2 黑洞 fail-closed 与 0 后台 Geo 下载 |
| **M3 统一 Helper 与 `console-v2.sock`** | 第 2、3、10 节 | `cm-helper` 一次性 rendezvous + 双向 `LOCAL_PEERTOKEN` + `nobody` 隔离 + 故障注入（PF 篡改/Helper 强杀/Mihomo 崩溃/睡眠唤醒）全过；`ProxyPage` 5 分区与 8 条 RPC 全过且 0 越界 0.8.0 功能 |
| **M4/M5 打包、合规与实机验收** | 第 1、7、10 节 | 洁净无 Python/Ruby/Xcode CLT Mac 全流程通过；0.6.2 实测回放准确停在 `handoff.py:133` 手动升级提示；轻量 ZIP `<= 64 MiB`（目标 `<= 32 MiB`）、0 `.py`、0 本机路径泄漏；GPLv3 §6(d) 源码归档离线复现 `mihomo` 字节一致；外部 TUN 老用户升级 0 降级、0 自动换线 |
