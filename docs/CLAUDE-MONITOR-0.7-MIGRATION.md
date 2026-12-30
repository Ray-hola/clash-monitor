# Claude Monitor 0.7 迁移方案

**建议用 Swift 做原生控制台，Rust + Tokio 做常驻网关。先完成 M-1 边界实测与安全模型定稿，再验证每次放行和断开的决定，最后迁移实际流量。**

方案基于 [v0.6.2 · 181a057](https://github.com/Ray-hola/clash-monitor/tree/v0.6.2)。本文明确拆分 **0.7.0**（独立、安全、稳定）、**0.8.0**（代理体验与物理迁移）与 **明确不做** 边界，并在 M0 之前增设 **M-1** 前置架构与实测阶段。当前 0.6.2 可继续使用；迁移期间不在工作中的 Mac 上做断网或切换模式实验。

## 1. 版本边界：0.7.0、0.8.0 与明确不做

| 范围 | 纳入内容 | 关键约束 |
| --- | --- | --- |
| **0.7.0（独立、安全、稳定）** | Rust 常驻核心（`cfc-gateway`）与 Tokio 转发；零 Python / Ruby 运行时依赖；Swift 原生控制台与极简「代理」页；内置 Mihomo（**实验性 / 可选启用**）；外部 Clash Verge Rev TUN 模式完整保留不降级；本地 YAML + VLESS + 已测试 Trojan 离线导入；手动切节点、可信自动切换（Config Digest V2）、单节点延迟探测、配置回滚；显式两档引导 DNS 策略；三层访问控制；统一最小化 root 保护助手（`cm-helper`）；Santa 接入延续；现有自动更新器兼容；显示名切换为 **Claude Monitor** | 内置 Mihomo 在通过 M-1 实机 DNS 抓包晋级门禁与 M2b / M5 实机验收前**不取代外部 TUN 成为默认模式**；已有外部 TUN 用户绝不因升级自动切换；导入仅限离线本地文件/节点链接，不接受远程订阅 URL |
| **0.8.0（代理体验与物理迁移）** | 远程订阅 URL 导入；订阅定时刷新与待确认差异对比（diff）界面；扩展更多代理协议；节点可用性历史与质量趋势；检测页原生化（替代 WebKit `ChecksWeb`）；物理路径、`.app` 目录名与仓库改名迁移 | 以 0.7.0 稳定常驻核心为基础分阶段交付；物理改名须经支持双固定名称的过渡版本 |
| **明确不做（Non-Goals）** | 任意 Mihomo 内核版本切换或运行时下载内核；完整 Clash 规则编辑器；宿主机系统代理接管或内置模式开启系统 TUN 自动路由；复杂地理分流规则；第三方脚本执行（`script` / 外部 `provider` / `external-ui`）；虚拟机隔离；要求新增 Apple 开发者账号 | 每个发布版本只携带唯一固定、构建时钉死摘要的 arm64 Mihomo 二进制；宿主机未覆盖路径保持如实披露 |

### 用户会感受到什么变化

- 产品显示名统一为 **Claude Monitor**。保留小螃蟹图标、菜单栏、「代理」入口、首次启动向导、macOS 设置页留白风格和受保护的 Claude Desktop、Claude Code、专用 Chrome 入口。
- 正式包目标是在没有 Python、Ruby 和 Xcode Command Line Tools 的 Mac 上完成安装、启动、监控、代理管理、更新与回滚（构建和测试仍可用 Python）。Santa 继续按原接入状态核验。
- **已有外部 Clash Verge Rev · TUN 用户**升级后维持原外部模式、TUN 五项必检与可信自动组，不降级、不自动切线。**新机或主动切换用户**可显式选择试用内置 Mihomo（应用专用，实验性），向导清楚披露「仅保护受管应用，未开启系统 TUN」及 macOS 系统代发 DNS / ICMP 边界，导入本地配置并完成授权后运行；在通过 M-1 门禁 2（Gate 2）之前，外部 TUN 仍为默认推荐路线。
- 控制台新增独立「代理」页（保留顶栏快速状态浮层并加「管理代理…」跳转），分开展示当前路径、备用节点状态、上次验证剩余有效期、阻断原因与恢复前还需通过的检查。仅主节点正常时显示「当前节点可用，暂无可确认的备用节点」。提供只读诊断，外部共享组下不主动更改 `GLOBAL` 或规则。
- 保留退出控制台后继续保护的行为。常驻核心首次从 Python 切换到 Rust 时安排一次可预期的切换，受保护连接可能重连；此后的兼容控制台更新仍要保留现有连接。

改写语言不会修好不可用的上游线路，也不会扩大现有 PF 与 Santa 的内核覆盖面。专用组 TCP/UDP 隔离、匹配签名的启动限制、诊断抽样分别验收。保留[隔离审计](NETWORK-ISOLATION-AUDIT.md)列出的边界，**无论内置模式还是外部 TUN 模式均不承诺全协议、任意进程零泄漏**。

## 2. 为什么先迁移决策

0.6.2 的 [HTTPS 探测](../checks-rs/src/health.rs)和 [VPN 必检](../checks-rs/src/vpn.rs)已经在 Rust 中运行。[guard.py](../Sources/guard.py) 同时决定何时放行、维护连接、处理切换并协调防火墙。[relay.py](../Sources/relay.py) 只驱动读写循环。只重写这个循环，网关仍依赖 Python。

上次发布期间的两次阻断持续约 166 秒和 250 秒。日志先出现 HTTPS `connection`，随后出口查询耗尽重试，候选节点均未确认可用，最终自动恢复。这能证明当时的检查结果，无法据此判定具体网络故障点，也不能认定两次都是误判。将这两段时间线转成脱敏测试数据，缺失的事件标记为未知。

当前 Rust 探测将请求错误分为 `timeout` 和 `connection`，[Python 接收端](../Sources/health_probe.py)只对明确超时等指定情况重试。新协议拆分本地代理连接、隧道建立、TLS 超时、证书失败、HTTP 状态、响应读取、检测组件故障。证据不足的连接错误保留原阻断行为，不能凭“接近 5 秒”推断可重试。先重现故障、比较新旧判定，任何改变重试范围的优化单独评审。

## 3. 名称迁移与兼容

| 层次 | 0.7 的处理 | 验收 |
| --- | --- | --- |
| 用户看到的名称 | 主窗口、菜单、设置、更新、通知、安装器、帮助和 Release 标题统一为 Claude Monitor。辅助检测入口显示 Claude Monitor · 完整检测。保留 Claude Gateway 的启动职责与第三方产品原名 | 在中英文系统下逐项检查 Dock、菜单栏及首次安装文案，明确独立项目身份 |
| 已安装的路径 | 先用 `CFBundleDisplayName` 切换显示名，过渡期沿用 `Clash Monitor.app` 等磁盘文件名与现有可执行文件名 | 旧 Dock、CLI 链接、浏览器扩展、深链、手动升级和卸载都能找到同一套应用 |
| 本地身份及数据 | 保留 `local.clashforclaude.*` 标识、`clashforclaude://`、`ClashForClaude` 支持目录、`guard.lock` 网关锁、已保存端口、手动断网标志、可信组摘要、Santa 接入记录和回滚目录 | 新旧版不会各开一个网关，不重复登记，不重新学习节点。系统重新要求授权时按实际状态提示 |
| GitHub 与发布链 | 过渡期沿用 `Ray-hola/clash-monitor`、`Clash-Monitor-…` 资产名和 ZIP 根目录、现有发布公钥及签名命名空间。保留 Full、轻量版和各自的清单与签名 | 用旧更新器实测发现版本、下载、验签和拒绝不兼容热切换。旧链接继续可用 |

**先改显示名，物理路径和仓库改名留待 0.8.0 另行迁移。** [旧版安装器](../scripts/monitor_retention.py)、[CLI 绑定](../Sources/claude_binding.py)、[下载器](../Sources/delivery.py)和[解包器](../Sources/handoff.py)都校验精确名称。未来若统一物理文件名，须先发布能识别两套固定名称和版本范围的过渡版，逐一更新已核实的旧入口，遇到用户自定义链接或双安装冲突则停止并保留原状。不要放宽到任意路径或任意签名。保留 Bundle ID 也不能保证沿用所有 macOS 权限，需实际验收代码身份及授权。[Apple 关于代码身份的说明](https://developer.apple.com/documentation/technotes/tn3127-inside-code-signing-requirements)

## 4. 目标架构与安全边界（M-1 修订）

```text
SwiftUI / AppKit 控制台 (ClashForClaude)
    ── console-v2.sock（Layer 3 双向身份核验，与 0.6.2 共用 guard.lock）──
Rust 常驻网关 (cfc-gateway)
    ├─ 放行状态机 (policy.rs)、租约看门狗与 Tokio 有栅栏转发
    ├─ Listener 1A: 127.0.0.1:<app_port>（PF 锁给受保护组 60000+uid）
    ├─ Listener 1B: 127.0.0.1:<internal_port>（内部探针/检测页，按会话 Basic 鉴权 + 目的白名单）
    ├─ 既有 Rust 探测进程 (cfc-checks，经私有 stdin JSON 获取内部/上游凭据)
    └─ 单条双向绑定 Unix socket（零路径传递，仅传规范化 JSON 字节流）──
        统一最小化 root 保护助手 (cm-helper，静态链接 Sources/status.c，零 Python/Ruby/YAML)
            ├─ PF 规则核验、进程连续审计、Santa 状态核验、原生 cm_owns_listener
            └─ 仅内置模式：work/core.sock (0700 nobody:nobody) ── 内置 Mihomo (nobody)

受保护的 Desktop / CLI / Chrome (gid = 60000 + uid)
    → 127.0.0.1:<已保存的 app_port>（PF 阻断其直连 internal_port / 17893 / 7893 / 外网）
    → 二选一的专用上游（显式持久化 proxy-mode.json，严格互斥）
        ├─ 外部模式（默认/保留）→ 127.0.0.1:7893  → Clash Verge Rev 专用组（透明 L4 转发）→ 已验证出口
        └─ 内置模式（实验性/可选）→ 127.0.0.1:17893 → 随附 Mihomo（Layer 2 会话凭据 + PF user 围栏）→ 已验证出口
```

- **Swift（`ClashForClaude`）** 负责界面、状态订阅和用户确认，仅使用 macOS 13.0+ SwiftUI/AppKit API。新增极简 `ProxyPage`（延续 `ConsoleLayout` 留白规范），保留 `ChecksWeb` 检测页与浏览器扩展（检测页原生化留待 0.8.0；浏览器扩展 `ProxyPanel` 的 NativeMessagingHost 由零 Python 原生入口 `Contents/MacOS/cfc-cli --proxy-panel` 接替 `Sources/proxy_panel.py`，并通过下述收口通道 `proxy-panel.sock` 经 `cfc-gateway` 转发）。[Setup.swift](../Sources/Setup.swift) 移除 `xcode-select`、Python 和 Ruby 依赖检查，改用原生二进制与 Santa 安装包校验。[App.swift](../Sources/App.swift) 用直接 POSIX `AF_UNIX` 客户端替代 `python3 guard.py --attach` 子进程，且 UI 失联不能放行、重置手动断网或终止后台保护。
- **Rust（`cfc-gateway`）** 复用 [checks-rs](../checks-rs/Cargo.toml) 的 Tokio、网络检测和监听快照能力。新增独立策略库 `policy.rs` 与常驻转发程序。检测进程提供证据，只有一个网关持有监听、连接和放行权。更新、文件解析和外部命令使用限时任务，不能拖住撤销放行。
- **统一最小化 root 保护助手（`cm-helper`）** 合并原 [firewall_watch.py](../Sources/firewall_watch.py)、[managed_mihomo.py](../Sources/managed_mihomo.py) 与 [firewall.py](../Sources/firewall.py) 的特权动作，静态链接 [status.c](../Sources/status.c)（避免从用户可写的 `~/Applications` 加载 dylib），不含任何 Python / Ruby 或 YAML 解析器，无常驻 `LaunchDaemon`。
- **上游边界** 应用只连接本机已核验的 `app_port`。两种上游严格互斥：端口冲突、内核退出或控制器失联时保持阻断，绝不自动切换至另一端口、系统代理或直连。

### 4.1 内置 Mihomo 与外部 TUN 能力矩阵（诚实边界与晋级门禁）

**交付形态。** Full 和轻量版都携带同一份固定版本、构建时钉死 SHA-256 的 Apple Silicon 未修改 Mihomo 可执行文件，遵循 Apple TN2206 放置于 `Clash Monitor.app/Contents/Helpers/mihomo`（单独 ad-hoc 签名以保证 `codesign --verify --deep --strict` 通过），其许可与来源说明位于 `Contents/Resources/Mihomo/`。Full 额外带固定版本 Santa 官方安装包及许可文件。Mihomo 以低权限 `nobody` 子进程运行，关闭控制台时由常驻网关与 `cm-helper` 维持运行，停止网关时原子清理子进程组。

**现有原型需要拆除的依赖。** [旧管理程序](../Sources/managed_mihomo.py) 从 Clash Chromium 应用包查找内核，默认从 Verge 运行配置导入，且将 `skip-cert-verify` 放入字段白名单却未拒绝 `true`；[网关](../Sources/guard.py) 与 [App.swift](../Sources/App.swift) 还会因检测到文件或目录而隐式切入内置分支；公开构建的 [build.sh](../build.sh) 当前移除了旧内核打包变量。0.7.0 将 Mihomo 从 [scripts/package-chromium.sh](../scripts/package-chromium.sh) 彻底解耦，改为独立资源路径、显式持久化模式（`proxy-mode.json`）与独立信任摘要（`managed-fallback-v2.sha256`）。禁止凭内核文件存在、旧目录或端口响应自动选择模式。

**为什么不能直接宣称内置模式等同于外部 TUN。** 代码审查确认：[firewall.py](../Sources/firewall.py) 按 Darwin `pf.conf(5)` 仅能对 `proto { tcp udp } ... group <60000+uid>` 生效，无法拦截受管应用经 `AF_UNIX`/Mach IPC 委托给系统守护进程 `mDNSResponder` 与 `trustd` 发出的请求，也无法拦截非 TCP/UDP 的 ICMP 数据报。同时，Claude Desktop（Electron）未配置 `--host-resolver-rules`，Claude Code CLI 仅依赖代理环境变量；而 [vpn.rs](../checks-rs/src/vpn.rs) 的 `scoped_dns()` 和 [leak_monitor.py](../Sources/leak_monitor.py) 都只通过网关代理探测，无法观测上述旁路。反过来，**外部 Clash Verge TUN 也并非绝对零泄漏**：macOS `mDNSResponder` 对绑定物理网卡 `en0` 的局域网 DHCP DNS（`route-exclude-address`）、仅 IPv4 TUN 时的 IPv6 逃逸，以及 Verge 主路由处于 `Rule` 模式时将 `trustd`/Apple OCSP 判为 `DIRECT` 出 `en0`，都可能绕开代理出口。

下表采用诚实的五态分类（`内核强约束` / `宿主机 TUN 路由` / `仅应用层约定` / `显式引导依赖` / `已知未覆盖边界`），并在 M-1 实机抓包后写入可核验数据：

| 维度 | 模式 A：内置 Mihomo · 应用专用（0.7.0 实验性 / 可选） | 模式 B：外部 Clash Verge Rev · TUN（0.7.0 默认 / 保留） |
| --- | --- | --- |
| 受管应用直连 IPv4/IPv6 TCP & UDP（含直连 UDP/53、QUIC、STUN、mDNS 及绕过直连 `7893`/`17893`） | **内核强约束**：PF 仅放行 `127.0.0.1:<app_port>`，其余 TCP/UDP 阻断（含子进程组继承） | **内核强约束**：相同 PF 专用组规则 |
| 业务 HTTP/HTTPS/WS（经网关 `CONNECT` 远端解析） | **内核强约束 + 仅应用层约定**：受管应用走网关，业务域名由代理端解析 | **内核强约束 + 宿主机 TUN 路由**：应用走网关，五项 VPN 必检核验 |
| `mDNSResponder` 系统代发 DNS — 专用 Chrome（含 `--host-resolver-rules`） | **仅应用层约定**：依赖浏览器开关，须经 M-1 T5a 实测验证 `en*` 零业务域名查询 | **宿主机 TUN 路由***：默认走 `utunN`，但受局域网作用域 DHCP DNS / IPv6 边界影响 |
| `mDNSResponder` 系统代发 DNS — Claude Desktop & Claude Code CLI（无 `--host-resolver-rules`） | **已知未覆盖边界**：PF 不拦截 Mach IPC，须经 M-1 T2/T5b/T5c 实测并量化 | **宿主机 TUN 路由***：默认走 `utunN`，受局域网作用域 DNS、IPv6 及 Verge 规则模式影响 |
| `trustd` OCSP/CRL 证书吊销查询与 `codesign` 校验 | **已知未覆盖边界**：PF 不拦截 `trustd`，须经 M-1 T3/T5 实测并量化 | **宿主机 TUN 路由***：若 Verge 宿主机处于 `Rule` 模式，Apple/OCSP 可能 `DIRECT` 出 `en0` |
| IPv4/IPv6 ICMP 与非 TCP/UDP 协议 | **已知未覆盖边界**（永久如实标注；无 Developer ID `NEFilterDataProvider` 不可宣称覆盖） | 非回环 IPv4 属 **宿主机 TUN 路由**；回环 ICMP 及未路由 IPv6 仍属 **已知未覆盖边界** |
| 代理节点自身域名引导解析与建链 | **显式引导依赖**：IP 节点零直连 DNS；域名节点仅走用户确认的 IP 字面量加密 DoH/DoT，不可达即 fail-closed | 由外部 Clash Verge 自行管理 |
| 对宿主机无关应用、默认路由与系统代理的影响 | **内核强约束无干扰**：关闭 TUN、自动路由、局域网监听与系统代理写入（M-1 T7 验证） | 宿主机级 TUN 接管全局流量，影响所有应用 |
| 本机端口访问控制（`App -> Gateway -> Mihomo`） | **内核强约束 + 三层访问控制**（PF + Layer 1B + Layer 2 会话鉴权 + Layer 3 助手隔离） | **内核强约束 + 外部专用入口检查**（不对 Verge 控制器做控制台写操作） |

**两级晋级门禁（撤回“新安装立即默认内置模式”）：**

1. **门禁 1（Gate 1 — 0.7.0 实验性 / 可选启用准入门禁）**：完成 M-1 阳性对照（T0）与零环境漂移校验；模式 A 与模式 B 均通过直连 TCP/UDP 零逃逸（T1）；内置 Mihomo 通过 IP 节点零 DNS、显式 DoH 引导不回退系统 DNS、黑洞引导 fail-closed 及零 Geo DB 下载验证（T6a–T6d）；在专用测试机完成三款受管应用实测并产出脱敏报告 `docs/benchmarks/m1-dns-isolation-0.7.0.json`；UI 向导与[隔离审计](NETWORK-ISOLATION-AUDIT.md)如实披露所有观测到的边界，零虚假“零泄漏”承诺。
2. **门禁 2（Gate 2 — 未来晋升为新安装默认的硬门槛）**：在专用测试机连续 ≥ 3 轮冷启动 + 活跃会话 + 60 秒空闲实测中，模式 A 下专用 Chrome、Claude Desktop 与 Claude Code CLI 在 `en*` 上均观测到 **0 条** `claude.ai` / `claude.com` / `anthropic.com` / `api.anthropic.com` 或用户请求业务域名的 `mDNSResponder` 查询，且目标 TLS 握手的 `trustd` OCSP/CRL 边界得到验证与明确处置（区分 `codesign` 自身的 Apple 查询）。**若 Claude Desktop 或 CLI 任一应用在模式 A 下出现业务域名 `mDNSResponder` 外泄，则门禁 2 不通过，内置模式必须保持“实验性 / 可选启用”并展示按应用粒度的边界提示。** 无论门禁 2 是否通过，已有外部 TUN 用户均永不自动迁移。

### 4.2 三层访问控制模型

0.6.2 的隔离重点在于阻止受管应用直连外网，但若引入内置 Mihomo，仅绑定 `127.0.0.1` 不足以证明调用者身份：同 UID 的普通进程可能蹭用网关或 `127.0.0.1:17893`，受管应用或任意本地脚本也可能滥用 0.6.2 原型中未做对端 PID/GID 校验的 `control.sock`。0.7.0 建立三层纵深访问控制：

1. **Layer 1（App -> Gateway，双监听器拆分 + PF 组锁定）**
   - **Listener 1A（`127.0.0.1:<app_port>`，持久化于 `gateway.json`，`MAX_PENDING = 128`）**：保留无鉴权有线格式，100% 兼容正在运行或恢复接管的 0.6.2 受保护应用（`protected_instances()`，避免向浏览器命令行 `--proxy-server` 注入明文密钥）。由 PF 锚点 `com.apple/clashforclaude-<uid>` 在内核层锁定：仅允许 `group <60000+uid>` 访问 `<app_port>`，其余同用户普通进程及其他 UID 访问 `<app_port>` 立即收到 `block return`（TCP RST / `ECONNREFUSED`），防止蹭网或占满 128 个待连接槽位。`cm-helper` 持续用原生 `cm_owns_listener(gateway_pid, app_port)` 核验监听归属；若 `cfc-gateway` 退出，PF 在 1 秒内退化为纯锁定规则（仅保留 `block return out quick proto { tcp udp } from any to any group <60000+uid>`），既保持存活受保护应用断网，又释放 `<app_port>` 避免端口抢占。
   - **Listener 1B（`127.0.0.1:<internal_port>`，仅内存临时端口，`MAX_INTERNAL_PENDING = 32`）**：承接普通 GID 内部调用方——`cfc-checks resolver-sample`、`cfc-checks serve`（`ChecksWeb`）以及需要走网关的更新下载（`delivery` / `desktop_update` 优先复用进程内 `Gate` 准入或使用 `updater` 作用域令牌）。强制 `CONNECT host:443` 与常量时间校验的 `Proxy-Authorization: Basic <base64(scope:token)>`（令牌仅经 `stdin` JSON 或 `console-v2.sock` 内存下发，转发前剥离请求头），按作用域强制目的主机白名单（`resolver` 仅 4 个诊断域名；`checks` 仅 `targets.json` 目标、`claude.ai`/`claude.com` 与 4 个诊断域名；`updater` 仅 Anthropic / GitHub 发布域名），并共享 `Gate` 的 `generation` / `audit_pause` / 撤销栅栏，且不挤占 Listener 1A 的 128 个待连接名额。
2. **Layer 2（Gateway / Probes -> 内置 Mihomo `127.0.0.1:17893`）**
   - **采用“会话级 256-bit 凭据 + 轻量 PF `user <uid>` 围栏”，不采用“专用网关 GID（`61000+uid`）”作为主控方案。** 专用网关 GID 需要由 root 启动或重执行 `cfc-gateway`（破坏无特权启动、常驻接管与兼容热交接），且在 PF 意外失效的 ≤ 0.75 秒检测窗口内会令 `17893` 完全裸露。改为：
     - 内置模式下 PF 增加 2 条轻量规则：仅允许 `user <uid>` 访问 `127.0.0.1:17893`，其余（含 `group <60000+uid>`、其他用户及 `nobody` 自身 SSRF）全部 `block return`。
     - `cm-helper` 每次启动/重载 Mihomo 时用 CSPRNG 生成临时 128-bit 用户名 + 256-bit 密码，仅写入 `cfg/config.json`（普通用户不可读）并通过认证后的助手 socket 仅在内存中交给 `cfc-gateway`；`cfc-checks`（`health` / `vpn-serve`）仅通过私有 `stdin` JSON 接收，利用离线已缓存的 `reqwest 0.12.28` 原生 `Proxy::basic_auth` 鉴权，零 `Cargo.lock` 改动。凭据绝不写入 `listeners.json`、命令行参数、环境变量或日志，每次重启 Mihomo 立即轮换。
     - 内置 Mihomo `17893` 配置为 `type: mixed`、`udp: false`、`skip-auth-prefixes: []` 并配置 `users` 与顶层 `authentication`。外部模式（`7893`）保持 0.6.2 透明 L4 TCP 转发不变；内置模式（`17893`）下，`cfc-gateway` 使用离线已缓存的 `httparse 1.10.1` + `base64 0.22.1` 执行最小化 fail-closed 预握手（支持 HTTP `CONNECT` 与 SOCKS5 RFC 1929 `CMD=CONNECT` + `ATYP=0x03`，网关本身零本地 DNS；剥离客户端 `Proxy-Authorization`、禁止向客户端透传 `407`、拒绝 `Transfer-Encoding`/非零 `Content-Length`/回环与链路本地目标、拒绝明文 `http://` 返回 `405`）。M2b 须对真实 Mihomo 二进制做未鉴权 HTTP / SOCKS5 / 错误凭据 / UDP ASSOCIATE 全负向测试；若发现 `mixed` 鉴权异常，启动预设回退：改 `17893` 为 `type: socks` 并在 `cfc-gateway` 内提供仅限探针使用的鉴权 HTTP-to-SOCKS5 适配。
3. **Layer 3（Console -> Gateway -> Helper -> Mihomo 控制面）**
   - **彻底取消 Console 直连 Mihomo，废弃 0.6.2 原型中未校验对端的 `control.sock` 以及 [resident.py](../Sources/resident.py)。** 完整控制链固定为：`Swift 控制台` ↔ `console-v2.sock` ↔ `cfc-gateway` ↔ 单条双向绑定的助手 socket ↔ `cm-helper`（root）↔ `work/core.sock`（`0700 nobody:nobody`，仅 root 助手可穿透）。
   - `~/Library/Application Support/ClashForClaude/console-v2.sock`（`0600 uid`）与 0.6.2 的 `console-v1.sock` 分离协议但共用独占锁 `guard.lock`（避免双网关冲突，升级时可识别仍在运行的 0.6.2 网关并引导切换）。两端执行双向对端认证：`getpeereid`（`uid == self`、`gid == self`、`gid != 60000+uid`）+ `getsockopt(SOL_LOCAL, LOCAL_PEERTOKEN)`（`audit_token_t`，零 `/bin/ps` fork、消除 PID 复用 TOCTOU）+ `proc_pidpath` 核对同应用包内兄弟二进制（`ClashForClaude` ↔ `cfc-gateway`）+ 代码签名校验（`SecCodeCopyGuestWithAttributes`）。
   - `console-v2.sock` 采用 NDJSON v2 协议、`#[serde(deny_unknown_fields)]`、严格递增请求 `id`、握手签发 `session_id`、变更类指令强制携带乐观并发前提（`expected_generation` / `expected_digest` / 单次 120 秒 `preview_token` / `snapshot_id`）。帧上限拆分为普通指令 ≤ 8 KiB、`proxy.import_preview` ≤ 768 KiB（解码后原始载荷 ≤ 512 KiB），状态广播每 500 ms 仅推轻量 `proxy` 摘要（含单调 `groups_revision`），完整脱敏节点列表按需拉取 `proxy.list`，**全链路零密钥（不返回 `uuid`、`password`、`reality-opts` 密钥或上游凭据）**。所有变更类指令（`proxy.set_mode`、`proxy.select`、`proxy.import_commit`、`proxy.rollback`）在触碰 Mihomo 或助手前均先在 `cfc-gateway` 撤销放行（`invalidate_path`）。
   - 外部 TUN 模式（`7893`）下拒绝一切由控制台发起的 Mihomo 写入；若 `cfc-checks` 需独立只读核验内置内核，仅允许通过 `cm-helper` 暴露的专用只读投影通道（校验对端为已安装的 `cfc-checks` 且 `gid != 60000+uid`，仅放行脱敏 `GET /configs` 与 `GET /proxies`，零 `PUT`）。
   - **保留浏览器扩展（`ProxyPanel`）的零 Python 收口通道**：0.7.0 彻底移除 `Sources/proxy_panel.py` 与旧 `control.sock`，浏览器扩展的 NativeMessagingHost 改为调用原生二进制 `Clash Monitor.app/Contents/MacOS/cfc-cli --proxy-panel`（标准输入/输出 JSON 帧，零 Python）。由于受保护 Chrome 运行于 `gid == 60000+uid`，`console-v2.sock`、`helper.sock` 与 `work/core.sock` 仍 100% 拒绝 `gid == 60000+uid`，改由 `cfc-gateway` 额外监听单一严格收口的 `~/Library/Application Support/ClashForClaude/proxy-panel.sock`（`0600 uid`）：仅接受 `uid == self && gid == 60000+uid` 且 `LOCAL_PEERTOKEN` + `proc_pidpath == <bundle>/Contents/MacOS/cfc-cli` 的对端；仅开放 5 项扩展原语（`status`、`block`、`resume`、`list`、`select`），其中 `list`/`select` 完全由 `cfc-gateway` 代理并执行与 `console-v2.sock` 相同的脱敏、外部共享组只读拒绝与变更前先撤销放行（`invalidate_path`）屏障，绝不暴露 `import`/`set_mode`/`rollback`/凭据或原始 Mihomo 控制器。
   - **明确 macOS 签名边界**：在保持无 Apple 开发者账号（ad-hoc 签名、`TeamIdentifier` 为空）且 `~/Applications/Clash Monitor.app` 对当前用户可写的前提下，若攻击者已获得当前用户的任意代码执行权，本机 DAC 边界无法阻止其篡改用户自有文件。本模型依赖不可伪造的内核凭据（PF 与 `getpeereid`）严格隔离受保护应用（`gid = 60000+uid`）与其他系统用户，并借由 `root` / `nobody` 权限隔离防止普通用户进程直接读取 `cfg/config.json`、窃取 `17893` 凭据或绕过 `cm-helper` 配置白名单；受保护可执行文件继续由 root 管理的 Santa 规则防护。

### 4.3 统一最小化 root 保护助手（`cm-helper`）与原生 `cm_owns_listener`

- **单一原生 root 可执行文件**：`Clash Monitor.app/Contents/MacOS/cm-helper`（权限 `0755`，**绝不设 setuid**，不安装常驻 `LaunchDaemon`），整合一次性管理员命令（`prepare`、`launch`、`selftest`、`verify` 及降权内部子命令）与会话级后台监督模式（`serve`）。构建时静态链接 [Sources/status.c](../Sources/status.c)，彻底消除从用户可写目录 `dlopen` 劫持 `CMStatus.dylib` 的风险，清空子进程 `DYLD_*` 环境，并对 `santactl` 执行严格签名核验（`TeamID ZMCG7MLDV9`）。
- **一次性会合与双向绑定**：`cfc-gateway` 在 `/private/tmp/clash-monitor-<32-hex-csprng>/`（`0700`）创建一次性 `helper.sock`；`cm-helper prepare` 连接前核验 `cfc-gateway` 的 `uid`/`ruid`、`gid != 60000+uid`、微秒级启动时间戳 `birth_us` 及兄弟路径 `<bundle>/Contents/MacOS/cfc-gateway`，连接后通过 `cm_peer_audit_info`（`getpeereid` + `LOCAL_PEERPID` + `LOCAL_PEERTOKEN` `pidversion` + `PROC_PIDTBSDINFO`）双向锁定，随后 `cfc-gateway` 立即 `unlink` socket 并删除临时目录；`prepare` 将已连接 FD 移交给 `cm-helper serve`（关闭其余 FD），运行时 `/var/run` 下不存在任何用户可连接的控制 socket。`cm-helper` 通过 `kqueue(EVFILT_PROC | NOTE_EXIT)` 跟踪 `cfc-gateway`，一旦网关退出立即终止 Mihomo（`killpg`）、清理 `/private/var/run/clash-monitor-<uid>` 并退出，同时保留 PF 锁定锚点。
- **零路径传递与助手端独立白名单复核**：禁止非特权网关向 root 助手传递任何 `$HOME` 下的配置文件路径（彻底消除符号链接 / firmlink / 硬链接 TOCTOU）。`cfc-gateway` 在帧格式 `[length: u32 BE][msg_type: u8][UTF-8 JSON]` 上发送 `ApplyConfig` 规范化 JSON IR 字节流（载荷 ≤ 512 KiB、帧预分配硬上限 ≤ 1 MiB、JSON 嵌套深度 ≤ 16、读超时 2.0 s、写超时 1.0 s）。`cm-helper` 仅链接安全 Rust `serde_json` + `sha2`（**root 可信计算基零 YAML 解析器**），以 `#[serde(deny_unknown_fields)]` 与禁止重复键的 `StrictJsonSeed` 独立重验 VLESS / Trojan、组 DAG、引导 DNS 策略及 Config Digest V2，再从零合成最小化 Mihomo `config.json`。
- **受限 `nobody` 运行环境与固定内核验签**：`cm-helper` 沿自身 `proc_pidpath` 用 `O_RDONLY | O_NOFOLLOW_ANY` 打开 `Contents/Helpers/mihomo`，从已打开 FD 校验与编译期钉死一致的 `MIHOMO_SHA256` 后再复制到 root 独占目录 `/private/var/run/clash-monitor-<uid>/`（`0750 root:nobody`，`flock` 加锁）：
  - `bin/mihomo`（`0550 root:nobody`）
  - `cfg/`（`0750 root:nobody`），内含原子替换且对 `<uid>` 不可读、对 `nobody` 不可写的 `config.json`（`0440 root:nobody`）
  - `work/`（`0700 nobody:nobody`），仅存放 `core.sock`（及 M-1 确需时的只读最小 stub 文件）
  - 降权通过 `getpwnam("nobody")` 动态获取 macOS 无符号 `uid = 4294967294 / gid = 4294967294`（绝不硬编码 Linux 的 `65534`），在 `pre_exec` 中调用 `setgroups(1, &nobody_gid)` 清除 macOS 默认附带的 `everyone`/`localaccounts` 附加组，设 `RLIMIT_CORE = 0`、`setsid()` 独立进程组；若 `mihomo` 异常退出，立即触发撤销并按退避 `[1s, 2s, 5s, 15s]`（5 分钟上限 5 次）限次重启后重做全套必检，绝不回退外部 `7893` 或直连。
- **审计心跳隔离与休眠安全时钟**：`cm-helper` 内部将 750 ms 周期的 PF / 进程 / 监听审计置于独立 Audit Actor，写通道严格优先发送 `Heartbeat` 帧，避免 3.5 s `DelayProbe` 或 `ApplyConfig` 拖慢 PF 租约导致误断。助手与网关统一使用 `libc::clock_gettime(libc::CLOCK_MONOTONIC)`（在 macOS 休眠期间继续推进，不同于 `std::time::Instant` / `CLOCK_UPTIME_RAW`），确保唤醒瞬间过期租约立刻失效。
- **原生 `cm_owns_listener`（0.7.0 M1 增量导出，消除 `lsof` 子进程 fork）**：在 [Sources/status.c](../Sources/status.c) 中保留全部 0.6.2 既有导出符号与行为不变，仅使用公开 macOS SDK `libproc` 接口（`PROC_PIDTBSDINFO`、`PROC_PIDLISTFDS`、`PROC_PIDFDSOCKETINFO`、`proc_pidpath`）增量新增：
  - `int cm_owns_listener(int pid, uint32_t uid, uint32_t gid, uint16_t port)`：严格布尔返回（仅 `1` 表示确认、`0` 表示拒绝或错误，绝不返回 `-1`，避免在 C / Python / Rust 误判为真）；
  - `int cm_check_listener(int pid, uint64_t birth, uint32_t uid, uint32_t gid, const char *expected_path, uint16_t port, int strict_no_extra)`：返回细粒度诊断枚举 `enum cm_listener_result`（`1` / `0` / `-1..-10`），`strict_no_extra != 0` 时拒绝多余 TCP 监听或敏感 UDP 绑定；
  - `int cm_process_birth(int pid, uint32_t uid, uint32_t gid, const char *expected_path, uint64_t *birth_out)`：捕获微秒级启动时间戳用于跨轮防 PID 复用；
  - `int cm_peer_audit_info(int sock_fd, struct cm_peer_info *out)`：基于 `getpeereid`、`LOCAL_PEERPID`、`LOCAL_PEERTOKEN`（`pidversion`）、`PROC_PIDTBSDINFO` 与 `proc_pidpath` 完成 Unix socket 对端全量身份核验。
  - 算法采用前后夹心式 `PROC_PIDTBSDINFO` 快照：核验全部 6 项内核凭据（`uid`/`ruid`/`svuid`、`gid`/`rgid`/`svgid`，正确处理无符号 `4294967294`）、仅允许存活状态（`SRUN`/`SSLEEP`，拒绝 `SZOMB`/`SIDL`/`SSTOP`/`PROC_FLAG_INEXIT`）、精确比对规范化 `/private/var/run/...` 路径；FD 枚举带最多 3 次有界扩容重试（硬上限 1 MiB = 131,072 FD）；socket 严格校验 `SOCKINFO_TCP`、`IPPROTO_TCP`、`SOCK_STREAM`、`TSI_S_LISTEN`、`insi_fport == 0`、`ntohs(insi_lport) == port`、精确 `127.0.0.1`（及双栈 IPv4-mapped `::ffff:127.0.0.1`），明确拒绝 `0.0.0.0`、`::`、`::1`、`SO_REUSEPORT`（允许 Go `net.Listen` 正常的 `SO_REUSEADDR`）以及严格模式下任何意外的额外 TCP 监听或敏感 UDP 端口绑定。中位耗时 `< 100 µs`，彻底消除原每 0.4 秒调用 `/usr/sbin/lsof` 产生的 ~15–50 ms 开销（约 216,000 次/天 root fork）。该组增量接口同时导出于 `CMStatus.dylib`（100% 兼容既有 0.6.2 导出与单测）并静态链接进 `cm-helper`。

### 4.4 离线导入、最小化运行配置、显式引导 DNS 与 Geo DB 裁剪

1. **0.7.0 纯离线导入（无远程订阅 URL）**：内置模式支持（a）导入本地 YAML 文件、（b）粘贴 `vless://` / `trojan://` 节点链接、（c）经用户主动点击一次性读取本机现有 Clash Verge 配置（仅提取白名单 `proxies`/`proxy-groups`，自动剥离并忽略外部 Verge 顶层 `tun`、`external-controller`、`rules`、`providers` 等运行时字段）。采用两步式 **预览 → 确认** 流程（`proxy.import_preview` → `proxy.import_commit`）：逐条列出被接受节点（脱敏名称、协议、IP/域名提示）与被拒绝条目及原因，禁止静默丢弃或改写认证参数；若输入包含 `http(s)://` 远程订阅链接，明确返回 `E_SUBSCRIPTION_UNSUPPORTED_IN_0_7` 并提示远程订阅与自动刷新属 0.8.0 范围，绝不静默直连订阅服务器。
2. **最小化 `mode: global` 运行配置白名单**：由 `cfc-gateway` 与 `cm-helper` 共享同一套 Rust 严格校验模型（`#[serde(deny_unknown_fields)]`）：
   - 仅支持 **VLESS**（强制 `tls: true`，支持 `tcp`/`ws`/`grpc` 与 Reality）与 **已测试的 Trojan**（TLS 内建，支持 `tcp`/`ws`/`grpc`）；IP 字面量服务器强制要求填写 `servername`/`sni`。
   - **一律拒绝**：`skip-cert-verify: true`、`dialer-proxy`、`interface-name`、`routing-mark`、`ss-opts`、`proxy-providers`、`rule-providers`、`script`、`external-ui*`、TCP `external-controller`、`tun.enable: true`、`allow-lan: true`、`dns.listen`、环路/回环/链路本地/未指定服务器地址，以及 `DIRECT`/`REJECT`/`GLOBAL`/`PASS`/`COMPATIBLE` 保留名成员。
   - 代理组仅允许 `select` 与 `fallback`（2–8 个唯一叶子成员，测活 URL 仅限 [failover.py](../Sources/failover.py) 的 `TEST_URLS`，有向无环图深度有界），不拷贝任何用户分流规则。
   - 合成运行配置强制 `mode: "global"`、`GLOBAL: [<entry_group>]`、`rules: []`（仅当 M-1 实测证明 Mihomo 拒绝空规则时改用 `["MATCH,<entry_group>"]`）、`find-process-mode: "off"`、`geo-auto-update: false`、`geodata-mode: false`、`profile: { store-selected: false, store-fake-ip: false }`（禁用 `cache.db` 静默覆盖节点选择）。
3. **显式两档引导 DNS 策略（零静默回退系统 DNS）**：业务域名一律经代理解析（`#GLOBAL`）；针对代理服务器自身域名的启动解析，禁止隐式回退 `/etc/resolv.conf` 或 macOS 系统 DNS：
   - **档位 1 · `ip_only`（推荐默认，零直连引导 DNS）**：所有节点服务器均为已验证公网 IP 字面量且配置 TLS SNI（保留原主机名证书校验）；`proxy-server-nameserver` 与 `default-nameserver` 置为 fail-closed 回环陷阱（或经 M-1 实测确认为零外发 DNS 的空配置），Mihomo 启动、建链、切节点与测速全过程发出 **0 个** 直连 DNS 包。
   - **档位 2 · `explicit_doh`（域名节点显式勾选）**：仅允许 1–2 个用户明确确认的 **IP 字面量加密 DoH/DoT** 解析器（提供海外与国内可达预设：`1.1.1.1`/`1.0.0.1`、`9.9.9.9`、`8.8.8.8`、`223.5.5.5`/`1.12.12.12`），严格拒绝 `system`、`dhcp://`、明文 UDP/53 与域名形式 DoH URL；仅用于解析节点自身域名，该解析器不可达时直接 fail-closed，绝不回退系统 DNS。[Mihomo 节点域名解析说明](https://wiki.metacubex.one/en/config/dns/#proxy-server-nameserver)
4. **单节点延迟探测与配置回滚**：
   - `proxy.probe_delay` 仅允许对已验证叶子节点调用 `/proxies/<leaf>/delay`（禁止 `/group/.../delay`），测速 URL 由服务端从 `TEST_URLS` 固定下发，限制 `timeout=3500ms`、`expected=204`、外层上限 4 秒、全局最多 1 个并发、单节点 3 秒冷却；延迟结果**仅作 UI 展示，绝不授予或延长任何放行租约**。
   - 内置模式保留“当前 + 上一套”已验证配置快照（`0600`、`O_NOFOLLOW`）。回滚须校验目标 `snapshot_id` 与 `expected_digest`，先撤销放行，再以 JSON 字节流经 `cm-helper` 复核加载，绝不恢复历史放行结论。
5. **Geo DB 最小化裁剪离线验证矩阵与体积预算**：
   - 严格禁止打包 MaxMind GeoLite2 EULA 或未核清许可的第三方 `Country.mmdb` / `geoip.dat` / `geosite.dat`（消除约 31–47 MiB 未压缩膨胀与许可隐患）。
   - 编译 arm64 Mihomo 时采用 `CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 -mod=vendor -trimpath -ldflags="-s -w -buildid=..."`，去除非必需的 `-tags with_gvisor`（内置模式关闭 TUN），禁用 UPX（避免破坏 macOS Mach-O 签名），目标使 0.7.0 轻量 ZIP 控制在 **≤ 32 MiB**（硬上限 `< 64 MiB`，远低于 `handoff.py` 的 160 MiB 解压上限）。
   - M-1 执行四变体离线验证矩阵（无外网环境）：**V0**（0 个 Geo 文件，首选目标）→ **V1**（仅当 V0 报错时使用 `< 1 KiB` 构建期生成的干净空 MMDB 占位文件）→ **V2**（仅当 V1 仍不满足时评估最小化且同步按 GPLv3 发布的补丁）→ **V3 阴性对照**（故意注入一条 `GEOIP` 规则，确认离线测试框架能可靠捕获缺失/下载企图）。胜出方案须证明 `-d <work>` 内零自动下载、零意外写入 `cache.db` 或 Geo 文件。

### 4.5 Config Digest V2 与已归档 `serde_yaml 0.9` 替换方案

1. **Config Digest V2（递归键排序，消除嵌套顺序抖动且守住全部安全字段）**
   - 0.6.2 [failover.py](../Sources/failover.py) 借助 Ruby 仅对浅层键排序，嵌套对象（如 `reality-opts`、`ws-opts.headers`、`grpc-opts`）键顺序变动会引发误判或依赖 Ruby 行为；且 [checks-rs/src/listeners.rs](../checks-rs/src/listeners.rs) 当前将 YAML 反序列化为 `serde_json::Value`，会静默覆盖重复键并暴露于别名炸弹。
   - Digest V2 定义为带域分隔符的规范 JSON SHA-256：`hex_lower(SHA-256(domain_tag || "\n" || canonical_json_bytes))`：
     - 规范化值类型递归按键的 UTF-8 字节 / Unicode 标量值顺序排序（`BTreeMap<String, CanonicalValue>`，避免 UTF-16 代理对排序差异），**严格保留所有数组顺序**（备用组优先级、成员顺序、`alpn`、`nameserver`、`rules`），紧凑 RFC 8259 JSON 输出（无空白、原始 UTF-8）。
     - 严格区分标量类型（`443` 与 `"443"`、`true` 与 `"true"` 产生不同摘要），`-0.0` 归零，拒绝 `NaN`/`Inf`、任意层级的重复键、非字符串键、YAML 合并键（`<<`）、自定义标签（`!tag` / `!!ruby/object` / `!!binary`）、多文档流（`--- ... ---`）及非法 UTF-8 / UTF-16 BOM / 嵌入 NUL。
     - 显式域标签区分 `cm-digest-v2:proxy-def`、`cm-digest-v2:external-failover`、`cm-digest-v2:managed-failover`、`cm-digest-v2:managed-config` 与 `cm-digest-v2:external-route`：任意层级的映射键重排与空白/注释变动**不翻转摘要**；服务器、端口、认证凭据（`uuid`/`password`）、`flow`、TLS/SNI/`alpn`/`client-fingerprint`/`skip-cert-verify`、`reality-opts`/`ws-opts`/`grpc-opts`、组成员、优先级顺序、测活 URL 或引导 DNS 策略的任意变动均**立即翻转摘要**并触发撤销与复核。
   - **零 Ruby 的安全 V1 → V2 四态迁移**：外部模式遗留 `fallback-v1.sha256` 作为只读迁移输入，由纯 Rust 只读 V1 兼容校验器验证（与 0.6.2 Ruby + Python 至少 20 组含 ASCII / 中文 / Emoji / 嵌套字段样本达成 100% 一致）。仅当当前配置精确匹配旧 V1 摘要且通过全部 V2 安全检查时，才以 `O_NOFOLLOW`、`0600` 原子写入 `fallback-v2.sha256`（`v2:<64-hex>\n`，绝不自动学习）；**一旦 `fallback-v2.sha256` 存在（即使损坏），绝不回退查阅 V1**，必须 fail-closed 等待用户显式重新登记。内置模式独立使用 `managed-fallback-v2.sha256`，与外部模式严格隔离。
2. **已归档 `serde_yaml 0.9` 替换路线**
   - `checks-rs/Cargo.lock` 当前离线缓存 `serde_yaml = "=0.9.34"`，该 crate 已上游归档（RUSTSEC-2024-0320）且底层绑定包含大量 `unsafe` 代码的 `unsafe-libyaml 0.2.11`，并在默认反序列化路径上存在重复键静默覆盖与 100M 级别名跳转（Billion Laughs）OOM 风险。
   - **阶段 1（M1–M2 离线窗口，零联网 / `Cargo.lock` 冻结）**：在非特权进程（`cfc-gateway`、`cfc-checks`）中抽象统一 `YamlBackend` trait，立即移除 `serde_yaml::from_slice::<serde_json::Value>`，在现有 `serde_yaml 0.9.34` 外层封装自定义 `BudgetedCanonicalSeed`（`DeserializeSeed` + `Visitor`，键通过 `deserialize_any` 拒绝标量强转字符串），在每次访问回调前强制执行：输入 ≤ 2 MiB（内置导入 ≤ 512 KiB）、嵌套深度 ≤ 32、总节点 ≤ 250,000、展开字节 ≤ 16 MiB、拒绝重复键 / `<<` / 自定义标签 / 非字符串键 / 别名炸弹（`< 50 ms` fail-closed）。
   - **阶段 2（M2b 计划内离线供应商化，0.7.0 正式发布前）**：仅替换 `YamlBackend` 后端实现为纯 Rust、`#![forbid(unsafe_code)]` 的 **`saphyr-parser`**（事件流级直接限额，内置导入禁止别名展开 `max_aliases_expanded = 0`，外部 Verge YAML 设严格上限），彻底从依赖树清除 `serde_yaml` 与 `unsafe-libyaml`。不采用仍依赖不安全 C 翻译层的 `serde_yml`，也不自研 YAML 解析器以免与 Mihomo Go `yaml.v3` 产生解析差分。
   - **Root TCB 零 YAML 原则**：`cm-helper` 永久仅链接 `serde_json`（配 `StrictJsonSeed`）+ `sha2`，不引入任何 YAML 解析依赖（CI 通过 `cargo tree` 门禁检查）。

### 4.6 供应链、GPLv3 §6 合规、仓库 LICENSE 决策与 0.6.2 更新器兼容

1. **GPLv3 §6 源码与构建发布清单**
   - 按 [Mihomo GPLv3 第 6 节](https://github.com/MetaCubeX/mihomo/blob/Meta/LICENSE#L218-L261)（§6(d)）义务，绝不仅提供指向外部上游仓库的链接（防止上游删库或改史）。每次包含内置 Mihomo 的公开 Release 必须**在同一 Release 下同发**：
     - `mihomo-<tag>-<shortsha>-corresponding-source.tar.gz`（完整上游源码树 + `go mod vendor` 全部依赖 + `build-mihomo.sh` + `BUILD-INFO.json` + 完整 GPLv3 `LICENSE` + Go 第三方依赖声明）；
     - 独立校验与签名文件 `SHA256SUMS-Mihomo-Source.txt` 与 `SHA256SUMS-Mihomo-Source.txt.sig`（**严禁混入 `SHA256SUMS.txt`**）；
     - 本地留存不可变离线备份 ≥ 3 年。
   - 构建复现验收：在干净离线环境仅凭固定 Go 工具链与上述源码包运行 `./build-mihomo.sh`，必须产出字节完全一致的 arm64 Mach-O 二进制，其未签名前 SHA-256 与 `MIHOMO-SOURCE.txt` 钉死值一致，且二进制内不含 `$HOME/`、`/Users/` 或 `/private/var/folders/` 构建机路径（`scripts/release.py` 扩展扫描覆盖 `mihomo` 与全部新二进制）。
   - 应用包内 `Clash Monitor.app/Contents/Resources/Mihomo/` 随附完整 `LICENSE`、`MIHOMO-SOURCE.txt` 与 `MIHOMO-THIRD-PARTY-NOTICES.txt`；包外 `SOURCE.txt`、`Third-Party-Notices.txt` 与 `INSTALL.md` 标明 Mihomo 提交号、构建参数与对应源码附件指针。
2. **主仓库 `LICENSE` 决策清单（0.7.0 公开打标前必决）**
   - [README.md](../README.md) 当前注明“当前未指定开源许可证”（即默认保留所有权利）。若在 `Clash Monitor.app` 中随附 GPLv3 的 Mihomo，继续保持无许可证将带来 GPLv3 §5(c)/§7 法律风险。须在首个含 Mihomo 的公开 0.7.0 版本发布前完成决策、提交根目录 `LICENSE`、更新 `README.md`，并在 [scripts/release.py](../scripts/release.py) 中核对全部 Rust workspace（`checks-rs` + `gateway-rs` + `cm-helper`）依赖许可声明：
     - **选项 A（推荐）：`GPL-3.0-only`（或 `GPL-3.0-or-later`）** — 彻底消除随附 Mihomo 是否构成组合作品的争议，与当前全部离线 Rust crate（MIT / Apache-2.0 / Unicode-3.0 / BSL-1.0 / Unlicense）、macOS 系统库例外及独立安装包形态的 Apache-2.0 Santa 兼容。
     - **选项 B（可接受备选）：`Apache-2.0`** — 单向兼容 GPLv3 且含专利授权；要求严格保持进程边界（仅通过本地协议/API 通信、零代码链接、明确区分 Mihomo 通知边界）且主仓库源码持续公开。
     - **选项 C（备选）：`MIT`** — 边界要求同 Apache-2.0，不含显式专利条款。
     - **选项 D（打包 Mihomo 时禁止）：维持无 `LICENSE`（All Rights Reserved）** — 存在明确合规阻断风险，不予通过 M4 发布门禁。
3. **0.6.2 → 0.7.0 自动更新器兼容矩阵（硬约束）**
   - 为确保现有 0.6.2 用户不出现误报错误或中断现网连接，0.7.0 轻量包（`Clash-Monitor-0.7.0-macOS-arm64.zip`）必须严格保留五项 0.6.2 [delivery.py](../Sources/delivery.py) / [handoff.py](../Sources/handoff.py) 不变量：
     1. `SHA256SUMS.txt` 严格保持**单行**（仅 `Clash-Monitor-0.7.0-macOS-arm64.zip`）且沿用现有 ed25519 公钥与 `clash-monitor-release` 命名空间（Full 包与 Mihomo 源码包分别使用 `SHA256SUMS-Full.txt`、`SHA256SUMS-Mihomo-Source.txt`）。
     2. 轻量 ZIP 满足 `≤ 64 MiB` 压缩（目标 `≤ 32 MiB`）、`≤ 160 MiB` 解压总大小、`≤ 1024` 条目，零符号链接、零 setuid/setgid、零 `.py` 文件、零 `.yaml`/`.yml`。
     3. ZIP 顶层只允许 0.6.2 白名单内的 4 个文件（`SOURCE.txt`、`INSTALL.md`、`Rust-Notices.html`、`Third-Party-Notices.txt`）与 3 个精确命名的 `.app` 包（**不在 0.7.0 ZIP 根目录新增 `LICENSE`**，主许可文件放于 `Clash Monitor.app/Contents/Resources/Licenses/LICENSE` 并汇入顶层通知文件）。
     4. 保留 0.6.2 `handoff.py:fingerprint()` 校验的 4 个固定路径：`Contents/Resources/release_signers`、零 Python 的 `#!/bin/sh` 包装脚本 `Contents/Resources/Claude Code.command`（转发至 `../MacOS/cfc-cli`）、签名的 arm64 `Contents/MacOS/cfc-checks`、签名的 arm64 `Contents/Frameworks/CMStatus.dylib`；且 `mihomo` 置于 `Contents/Helpers/mihomo`。这样 0.6.2 更新器可通过验签与解包，并精确停在 `handoff.py` 常驻指纹门禁，向用户展示预期的“新版涉及常驻保护组件，请在方便中断时手动升级。现有连接未变”，保持现有会话 100% 不断且不反复重试。
     5. 所有通过验收前的 0.7.0 测试版 / RC 必须标记 GitHub `prerelease: true`，确保 0.6.2 的 `/releases/latest` 不会提前触发下载。
   - **0.7.0 原生 Rust 更新器**接替 `delivery.py`/`handoff.py` 后，其自身常驻指纹必须覆盖 `cfc-gateway`、`cfc-checks`、`cm-helper`、`cfc-cli`、`Contents/Helpers/mihomo`、`CMStatus.dylib`、`release_signers`、`Claude Code.command` 及任意随附 Geo 占位文件，确保 0.7.x 热交接只放行纯 UI/静态资源变更。

### 4.7 `gateway-rs` 离线依赖清单（复用 `checks-rs/Cargo.lock`）

M0–M2 全程保持离线构建（`cargo build --offline --locked`，不发起外网请求，不联网改写 `Cargo.lock`），`gateway-rs` 与 `cm-helper` 仅复用 [checks-rs/Cargo.lock](../checks-rs/Cargo.lock) 中已缓存的依赖版本：

- `serde = { version = "=1.0.228", features = ["derive"] }`
- `serde_json = "=1.0.149"`
- `sha2 = "=0.10.9"`
- `tokio = { version = "=1.50.0", features = ["rt-multi-thread", "macros", "io-util", "sync", "net", "time"] }`
- `libc = "=0.2.183"`
- `tempfile = "=3.27.0"`
- `base64 = "=0.22.1"`
- `httparse = "=1.10.1"`
- `serde_yaml = "=0.9.34"`（当前已为 `checks-rs` 离线缓存；M1–M2 仅在非特权 `YamlBackend` 后经 `BudgetedCanonicalSeed` 加固使用，M2b 经审计的离线供应商化替换为纯 Rust `saphyr-parser`，`cm-helper` 全程零引入）

（此外，`checks-rs` 侧已有离线缓存 `reqwest 0.12.28` 支持 `Proxy::basic_auth`，`cc 1.2.56` 或直接调用 `xcrun clang` 可用于静态编译 `Sources/status.c`。）

## 5. 新旧两版必须给出一致的决定

按 0.6.2 建立可重复回放的测试。每条事件带单调时间、路径标识、检测轮次、结果与错误类别。输出记录能否新建上游、现有连接继续或暂停或关闭、是否重试、何时到期及原因。使用合成节点和本地测试证书。真实故障只保留时间差和类别，不记录请求内容、节点地址、凭据或用户路径。

| 场景 | 要求 |
| --- | --- |
| 启动、恢复、唤醒后证据过期 | 默认阻断。按所选模式重新核验隔离、身份、专用入口和 VPN 五项必检，出口通过且连续两次 HTTPS 成功后才恢复。手动断网始终优先 |
| 单次明确的 TLS 或响应超时 | 仅在本轮开始时已放行、路径相同、其他保护仍有效的条件下保留连接并重试一次。按原整轮截止时间结束，连续超时不能滚动续期 |
| 出口服务暂不可用 | 五项报告完整、其余四项通过、仅出口不可用且旧结果仍有效才可暂用旧判断。最多两轮，失败不续期。任何来源明确不安全立即阻断 |
| 外部 TUN 失效、内置隔离或内核失效、专用路径不可信、硬性必检失败、PF 或身份确认异常 | 一旦确认立即撤销放行并关停受保护的旧流，不等待其他网络任务。丢弃旧轮迟到的成功结果。诊断抽样无结果不得充当必检通过 |
| 配置仅重写、连接取消 | 内容摘要（Digest V2）与实际路径均未变时，重读确认，不重置健康状态。标签页关闭、单个请求取消或对端正常半关闭不拖累其他连接 |
| 切换节点、配置内容或实际路径变化 | 撤销旧验证、旧连接池及在途结果，重新验证。采用 **Config Digest V2**（递归键排序、保留数组顺序），嵌套字段重排不触发误撤销，而服务器/端口/认证/TLS/SNI/成员/优先级/引导 DNS 变化必翻转摘要并要求显式复核。旧外部 `fallback-v1.sha256` 经纯 Rust V1 兼容校验器四态升级至 `fallback-v2.sha256`（零 Ruby、零自动学习、不降级），内置模式独立使用 `managed-fallback-v2.sha256` |
| DNS 样本不足或解析器归属异常 | 保留[泄漏监测](../Sources/leak_monitor.py)的四个来源和逐项错误提示，样本不足显示未知或部分结果，允许有界复查。诊断告警不能覆盖 VPN 中的 DNS 必检，必检明确失败仍立即阻断 |
| 主节点故障、备用健康 | Mihomo 负责选路。仅在已经阻断、可信登记有效、专用组独占且满足原控制条件时，才可恢复原自动组或请求复查。最短间隔 30 秒。共享组、规则模式、手动断网均不自动写控制器 |
| 两个节点均不可用 | 继续阻断，显示上次探测时间和下次复查。不得转直连、换用 GLOBAL、放宽国家检查或以延迟测试替代出口验证 |
| 进程快照短暂不一致 | 只对原规则允许复核的样本立即暂停双向转发，时限内（`< 200 ms` 且收到更新时间戳的健康样本）才恢复，且不得连续串联两次 `recheck_ps`。超时、重复异常、时间戳回放或其他保护过期则立即阻断 |

初版状态机 `gateway-rs/src/policy.rs` 逐项对齐 [guard.py](../Sources/guard.py)、[vpn_check.py](../Sources/vpn_check.py)、[firewall_watch.py](../Sources/firewall_watch.py)、[health_probe.py](../Sources/health_probe.py) 与 [failover.py](../Sources/failover.py)。TUN 有效期 2 秒，身份与 PF 样本 2.5 秒，身份复核 200 毫秒，出口 45 秒，代理健康基础有效期 9 秒，`recheck_pool` 冷却 30 秒。已开始的探测有单独的整轮上限，外部模式 15 秒、受管模式 23 秒，不能延长 TUN、身份或出口有效期。内部时间统一采用**精确整数纳秒（`MonotonicNs = u64`）与单一 `CLOCK_MONOTONIC` 域**（消除 IEEE-754 浮点舍入在 `200 ms` 等边界上的偏差，且在休眠唤醒后准确过期），用虚拟时钟分别测截止点之前（`-1 ms`）、恰好到期（严格 `<` 即失效）和之后（`+1 ms`）。

每次建立上游、连接完成、双向写入和暂停后恢复时都核对同一代 `generation` 放行状态。M2 Tokio 转发层采用同步 `std::sync::RwLock<FenceState>` + 无锁 `AtomicU64` 快路径（防止高并发读饿死撤销写者）包裹非阻塞 `try_write` 与 `shutdown(SHUT_WR)`，**利用 `!Send` 编译期禁止任何锁跨 `.await` 持有**；以单条电平触发 `tokio::sync::watch<WatchState>` 配合单一截止时间看门狗任务替代高频轮询（健康租约续期对活跃/等待连接零唤醒）；以显式 `(buf: Box<[u8; 65536]>, pos, len)` 可取消安全状态机取代 `AsyncWriteExt::write_all` / `copy_bidirectional`，保证 `audit_pause` 或撤销打断部分写入时不重发、不丢字节、不损坏流。验收比较撤销生效后新增的用户态写入（要求严格为 **0**），单独统计此前已提交给内核缓冲区的在途字节。[Tokio 写入与取消语义](https://docs.rs/tokio/1.50.0/tokio/io/trait.AsyncWriteExt.html#method.write_all)

## 6. 实施顺序（含 M-1 前置阶段）

各阶段先在独立目录和回环测试端口验证。开发阶段可保留 Python 做参照。新核心未验收前，既有 0.6.2 网关继续独占真实连接，且全部现有 0.6.2 单测保持 100% 通过。

| 阶段 | 工作与交付物 | 进入下一阶段前必须证明 |
| --- | --- | --- |
| **M-1　边界实测与架构定稿** | 执行内置模式 vs 外部 TUN 的 `mDNSResponder`/`trustd`/ICMP 实机抓包与能力矩阵校准；定稿三层访问控制模型、统一 `cm-helper` 协议、`Sources/status.c` 原生 `cm_owns_listener` 接口、Config Digest V2 与 `serde_yaml 0.9` 替换计划、Geo DB 离线裁剪矩阵、GPLv3 §6 与主仓库 `LICENSE` 决策清单 | 产出 `docs/benchmarks/m1-dns-isolation-0.7.0.json` 并满足门禁 1（并给出门禁 2 实测结论）；所有安全边界、接口契约与许可决策无内部矛盾；工作中的本机生产锚点与活跃会话零漂移 |
| **M0　冻结基线** | 从 0.6.2 导出行为清单、名称依赖清单、证据格式、脱敏故障回放（含 166 s / 250 s 时间线）、性能基准。清点 `guard.py`、`resident.py`、`firewall*.py`、`claude_*.py`、`proxy_panel.py`、`Setup.swift` 与安装脚本的解释器调用 | 旧版能稳定重现第 5 节各场景。每条失败可定位。每个 0.7.0 功能有对应新组件和验收用例 |
| **M1　Rust 决策对照** | 离线构建 `gateway-rs/src/policy.rs` 纯状态机（整数纳秒时钟）与 `YamlBackend` + `BudgetedCanonicalSeed`（Config Digest V2 + 纯 Rust V1 兼容校验），通过 `tests/compare_gateway.py` 并排回放 Python 与 Rust。先离线回放，再在测试构建中只读对照 | 对照进程不开代理端口、不发起额外探测、不写 PF 或控制器。错误放行、未解释的断开差异、旧结果复活均为 0；20+ 跨语言样本 V1 兼容与 V2 规范化 100% 通过 |
| **M2　Rust 监听与转发** | 接管测试端口，迁移 `Gate.accept`、`relay.py`、并发准入、同批合并 `admit_route`、Layer 1A/1B 双监听与 Layer 2 预握手（`httparse` + `base64`），接入 `cfc-checks`（经 `stdin` JSON 传递凭据），上线 `console-v2.sock`（共用 `guard.lock`） | 验证大流量、慢读、半关闭、登录回调、流式输出、128 待连接上限（Listener 1B 独立 32 槽不挤占）及 120 秒等待上限；阻断后用户态新增写入严格为 0；`audit_pause` 打断部分写入后恢复 SHA-256 100% 一致 |
| **M2b　内置 Mihomo 与依赖切换** | 将 Mihomo 从 Chromium 解耦至 `Contents/Helpers/mihomo`，实现离线本地 YAML / VLESS / Trojan 导入、两档引导 DNS、单节点延迟探测、配置回滚与 `managed-fallback-v2.sha256`；执行 Geo DB 四变体离线矩阵；将 `YamlBackend` 从 `serde_yaml 0.9` 切换为纯 Rust `saphyr-parser` | 实测真实固定版本 Mihomo：无 Verge 首装、未鉴权 `17893` 全部 fail-closed、IP 节点零直连 DNS、黑洞引导 fail-closed、零 Geo 自动下载、进程退出与双节点故障恢复；`cargo tree` 确认零 `serde_yaml` / `unsafe-libyaml` |
| **M3　系统接入与原生控制台** | 交付统一最小化 root 保护助手 `cm-helper`（静态链接含 `cm_owns_listener` 的 `Sources/status.c`，零 `lsof` fork，零路径传递，零 YAML 解析器）、连续身份核验、Santa 规则复核、Desktop 更新复核、零 Python `cfc-cli` + `Claude Code.command` 包装，及 SwiftUI `ProxyPage` | 用隔离测试机验证标准安装、自定义受管入口、下载与改名副本、更新替换、PID 复用、休眠唤醒、助手崩溃、PF 异常断链；普通 Chrome 与无关应用对照流保持可用 |
| **M4　名称、安装、更新与合规链** | 统一显示名为 Claude Monitor。提交主仓库 `LICENSE` 并更新 `README.md`；迁移零 Python 安装与更新器（含原生 Santa 安装包校验）；扩展 `scripts/release.py` 校验零 `.py`、全二进制 `arm64` / 签名 / 零构建机路径、轻量 ZIP ≤ 64 MiB（目标 ≤ 32 MiB）及 GPLv3 §6 源码包可复现构建 | 在无开发工具环境测试 Full 与轻量版安装；已接入 Santa 不重复提示且失效不降级；用 0.6.2 原版更新器离线回放验证 0.7.0 轻量包精准止步于 `handoff.py` 手动升级提示，坏签名/损坏包/中断不破坏现网 |
| **M5　候选版验收** | 一台无 Verge、无 Chromium 的专用测试机全新安装（验收实验性内置模式与外部模式切换），另一套环境从 0.6.2 升级并保持外部 TUN 模式。完成 72 小时稳定性测试与反向回滚演练，产出记录后再安排本机切换 | 所有硬性检查通过，确认切换时机。公开发布前核对两套 ZIP、各自清单与签名、GPLv3 §6 对应源码包及其签名和校验信息 |

### M-1 实机 DNS / `mDNSResponder` / `trustd` / ICMP 抓包方案

为避免空抓包误判“零泄漏”或干扰工作中的 Mac，M-1 实测按两阶段、三路关联采集执行：

- **三路采集流**：（1）权威报文真值：Apple PKTAP `/usr/sbin/tcpdump -i pktap,all --apple-pcapng -k INPSDF -U -n -s 0` 捕获 `en*`、`utun*`、`lo0`，离线按 `pid`/`epid`/`proc=mDNSResponder`/`proc=trustd`/`proc=mihomo` 切片，并强制跨全部包匹配每轮唯一金丝雀（canary）QNAME/URI（不单依赖可能缺省的 `epid`）；（2）客户端 PID 佐证：`/usr/bin/log stream --style ndjson --predicate '(process == "mDNSResponder" OR process == "trustd")'`（因默认脱敏 `<private>`，仅作时间与 PID 佐证，不作唯一证明）；（3）前后只读不变量快照：`pfctl -s info/-sr`、生产锚点 `com.apple/clashforclaude-<uid>`、`scutil --dns`/`--proxy`、`ifconfig -a`、`route -n get` 及 `cm_peers()`，前后哈希完全一致方有效，任何漂移判为 `ENV_DRIFT` 中止。
- **阶段 1（合成隔离探针 T0–T4、T6、T7）**：沿用 [scripts/audit-network-scope.py](../scripts/audit-network-scope.py) 模式，使用独立未占用测试组 `62000 + uid` 与临时锚点 `com.apple/clashforclaude-m1-<uid>-<pid>`（`finally:` 强制清理，不触碰生产锚点、`/Applications`、`~/Applications`、`ClashForClaude` 数据目录或钥匙串）：
  - **T0 阳性对照**：无保护基线必须捕获全部 4 类预期报文（直连 UDP/53、金丝雀 `mDNSResponder`、`trustd` OCSP、ICMP），否则判为 `HARNESS_INVALID`；若 `.invalid` 被本机短路则自动切 `.example` 防止假阴性。
  - **T1 直连拦截**：验证模式 A / B 均对直连 TCP/UDP、IPv6、QUIC、STUN、mDNS 及绕过直连 `7893`/`17893`（网关在线与离线）达到 **0 逃逸**，含子进程组继承。
  - **T2 `mDNSResponder` 合成 IPC**：覆盖 `getaddrinfo`、`CFHost`/`nw_connection`、`dns-sd` 与 IPv6 AAAA。
  - **T3 `trustd` OCSP/CRL 零钥匙串修改测试**：进程内临时 CA + `SecTrustSetAnchorCertificates` + `SecTrustSetNetworkFetchAllowed(true)`，分别嵌入 RFC 5737 IP 字面量（`192.0.2.53:80`）与金丝雀域名 OCSP URI，并观测 `codesign --verify --strict`。
  - **T4 非特权 `SOCK_DGRAM` ICMP**：测试回环 `127.0.0.1`/`::1` 及非路由 RFC 5737/3849（`192.0.2.1` `IP_TTL=1`、`2001:db8::1` `HOPS=1`），仅验证内核出接口而不触及公网。
  - **T6 内置 Mihomo DNS 引导与离线验证**：T6a IP 节点零 DNS 包；T6b 域名节点仅向显式 DoH 查节点域名；T6c 不可达黑洞 `192.0.2.53` fail-closed 且零系统 DNS 回退；T6d 零 Geo DB 后台下载。
  - **T7 宿主机无干扰**：无关对照进程零断连，系统路由/DNS/代理零变化。
- **阶段 2（专用测试机真实应用 T5a / T5b / T5c）**：在专用测试机或干净维护环境对专用 Chrome（T5a）、Claude Desktop（T5b）与 Claude Code CLI（T5c）在模式 A 与模式 B 下各执行 ≥ 3 轮冷启动 + 活跃会话 + 60 秒空闲，汇总产出不含凭据/路径的脱敏 JSON 报告 `docs/benchmarks/m1-dns-isolation-0.7.0.json` 后销毁 `0700` 临时 `.pcapng`/`.ndjson`，据此裁决门禁 1 与门禁 2。

**第一批工程交付顺序**：先完成 **M-1** 实测与契约落地，再推进 **M0 和 M1**，交付 `tests/fixtures/gateway/`、`tests/compare_gateway.py`、`gateway-rs/src/policy.rs`、`docs/benchmarks/` 下的边界/差异/性能报告。将 [网关测试](../tests/test_guard.py)、[配置重载测试](../tests/test_gateway_reload.py)、[自动切换测试](../tests/test_failover.py) 与 [身份监控测试](../tests/test_continuous_audit.py) 转为共享用例。发现旧版缺陷时保留原始复现，单列预期修复和安全依据，不能直接改基准让对比通过。

### 内置模式如何验收

当前 [原型测试](../tests/test_managed_mihomo.py) 和 [应用范围检查测试](../tests/test_vpn.py) 使用本地模拟数据和临时套接字。以下项目需另行在专用测试机启动真实固定版本内核实测：

1. 在未安装 Clash Verge Rev、Clash Chromium 的 Mac 上，显式启用实验性内置模式，从本地 YAML 与 `vless://`/`trojan://` 节点完成首次离线导入、关窗重开、整机重启及手动断网恢复。验证 Desktop 登录、CLI 流式会话和专用 Chrome，确认零缺失资源触发的后台下载，且输入 `http(s)://` 订阅链接被明确拒绝。
2. 对内核端口占用、未鉴权直连 `127.0.0.1:17893`、二进制摘要不符、监督进程失联、控制器无响应、异常退出、代理路径被切换、`SO_REUSEPORT` 抢占分别注入故障。确认立即撤销旧放行、没有偷偷改用外部入口、无孤儿进程，恢复必须取得新证据。
3. 结合 M-1 三路抓包对照记录主机默认路由、系统 DNS、系统代理及无关应用连接。分别观测业务域名、节点引导域名、三款受管应用的 `mDNSResponder`/`trustd` 及 ICMP 流量。确认只允许显式声明的引导依赖，受保护应用无法直连 `17893` 或外部地址；无法确认的项目绝不登记为通过，且门禁 2 未过前不设为新安装默认。
4. 覆盖外部模式升级、端口冲突、备用不可用、配置导入/修改/Digest V2 复核与配置回滚。外部用户安装带内核的新包后不应启动额外内核，停掉外部 TUN 时仍应阻断。

### 非预期断联怎么计数

每条用例先声明哪一时刻必须断、哪一段允许保持原连接、何时满足恢复条件。分别记录三类偏差：

1. **漏阻断**涉及放行条件已经失效却仍允许创建上游或转发数据。出现一次即停止切换。
2. **误断开**指在路径未变、必检仍有效且处于允许的重试窗口时，网关主动关闭本应保留的连接。上游自己关闭连接单独计数。
3. **恢复慢**从所有前置条件重新满足开始计时，到首个受保护请求成功为止。日志无法定位断开方时标为未知，安排补测。

例如，已建立的登录请求遇到一次明确超时，第二次在时限内成功，预期复用原连接。同一场景中若重试期间关闭 TUN，预期立即阻断，后来返回的 HTTPS 成功结果也不能重新放行。两条测试只改变一个条件。

## 7. 验收与回滚

### 发布前要看哪些数据

下表给出建议的验收条件和优化目标，实际改善幅度须在 M0 建立基线后再测。用同一台机器、同一构建模式、同一组虚拟节点和故障时间线，新旧版本交替运行至少 7 轮。分别测空闲、单路登录、32 路流式会话、128 路并发与故障恢复，记录控制台、网关、探测进程和助手的合计资源。

| 项目 | 判断方法 |
| --- | --- |
| 防护 | 对覆盖用例，错误放行、撤销后用户态新增写入、旧路径结果重新生效、受保护目标直连、未鉴权 `17893` 放行、未经许可的控制器写入均为 0。分别计量故障发生到发现、发现到停止写入的时间。任何绕行或延迟撤销回归均阻止发布 |
| 稳定性 | 正常网络和单次可恢复超时的对照场景中，非预期断开为 0。分别记录每千连接误断数、首次重新验证通过时间、待连接恢复 P95，排除上游本身不可用的时长并同时保留总中断时长 |
| 其他应用 | 在相同模拟网络下只注入网关故障。普通 Chrome 与独立对照程序持续收发，记录 PF 差异、系统代理、默认路由、GLOBAL 选择与普通应用断开数。不得新增影响无关应用的改动 |
| 性能 | 比较首次可用时间、首字节延迟 P50/P95/P99、吞吐、后台 CPU、唤醒次数和进程组常驻内存。建议目标为高并发准入 P95 降低 30%、空闲唤醒减少 25%，原生 `cm_owns_listener` 替代 `lsof` 后监控 fork 次数降至 0，吞吐与恢复耗时不出现可重复退化。禁止靠放宽检查或减少必检频率达标 |
| 长稳、安装与合规 | 候选版连续运行 72 小时，覆盖休眠、网络切换和更新失败，跟踪 FD、常驻内存和孤儿进程。正式包扫描零 `.py` 文件与解释器调用并离线启动，验证不再触发开发工具安装，记录需用户授权的步骤；复核轻量包体积、0.6.2 更新器回放、主仓库 `LICENSE` 及 GPLv3 §6 对应源码包可复现构建 |

### 如何切换和退回

1. **切换前**，在网关可用时先下载、核验并暂存三个应用，保存一套完整可验证的旧版和相应状态。检查旧版恢复所需的运行环境。旧版无法运行的新设备维持默认阻断，不能把不可执行的备份当成回滚保障。
2. **首次切换**安排在允许短暂重连的时段。先保存工作。原网关先关闭转发，保留隔离与手动断网状态。原进程退出并释放独占 `guard.lock` 后，按可恢复的安装记录替换三个应用。新网关独占监听，复查端口归属、PF、身份、已接入的 Santa、TUN 或对应隔离、专用路径、出口及 HTTPS。任一条件不明就保持阻断，不启动第二个网关抢占端口。
3. **失败回滚**适用于新进程崩溃、控制通道反复失败、安装不完整或配置迁移失败。保持阻断，按记录恢复旧应用、CLI 入口及兼容配置。保留最新手动断网意图，重新检查当前可信组和凭据。禁止恢复历史放行结果。上游故障单独重试，不反复降级或重装。新版本稳定、回滚路径验证且没有进程使用更早备份后，再按既有策略只保留当前版本与一套回滚备份。
4. **后续兼容更新**先校验签名、组件指纹与控制协议。兼容 UI 更新由新窗口确认接管后再关旧窗口。保留按连接固定转发版本的能力，兼容的转发策略只作用于新连接，旧连接继续受同一放行状态约束。涉及可执行转发核心、策略、防火墙、助手、内置内核或信任根的变更须另排切换时段。0.7.0 零 Python 包使用 [0.6.2 交接验证脚本](../scripts/verify-062-handoff.py)、[M4 打包回归测试](../tests/test_m4_bundle_and_070.py) 与 Rust 原生更新交接测试（`gateway-rs/tests/m4_updates_and_handoff.rs`）验证签名、常驻指纹门禁、`renamex_np` 原子替换与逆序回滚；既有 [原生交接测试](../tests/run_native_handoff.py) 与 [更新测试](../tests/run_handoff.py) 保留作为 0.6.2 Python 架构对照参考。

M-1 先完成边界实测与安全/合规基线定稿，M1 交付新旧决策差异表。只要有一条安全相关差异未解释，就继续用 0.6.2 承载真实连接。M5 之后才能依据实测数据判断可否发布 Claude Monitor 0.7.0。
