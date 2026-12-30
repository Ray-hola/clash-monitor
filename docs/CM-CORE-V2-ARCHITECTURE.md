# Airlock Core（内部代号 `cm-core` v2）架构设计：故障闭环零泄漏安全代理内核

> **品牌关系**：**Airlock**（`Airlock Core`）是通用、跨场景、零 GPLv3 的纯 Rust 故障闭环安全代理内核；**Claude Monitor** 是面向 Claude / AI 场景的首个上层桌面产品（*Powered by Airlock Core*）。协议 URI 支持首选 `airlock://` 并向后兼容 `cm://`；便携守护子命令支持 `cfc-gateway airlock-serve`（兼容别名 `cm-core-serve`）。
> **状态**：v2 架构设计与分阶段落地规范（基于已验证的 0.7.0 / `cm-core` v1 底座）  
> **定位**：**故障闭环零泄漏安全代理内核（Fail-Closed Zero-Leak Security Proxy Core）**  
> **关联文档**：[CM-RUST-CORE-AND-PROTOCOL-DESIGN.md](./CM-RUST-CORE-AND-PROTOCOL-DESIGN.md) · [NETWORK-ISOLATION-AUDIT.md](./NETWORK-ISOLATION-AUDIT.md) · [CM-CORE-E-COMMERCE-AND-IP-HYGIENE.md](./CM-CORE-E-COMMERCE-AND-IP-HYGIENE.md)

---

## 1. 产品定位与非目标（Executive Positioning）

`CM-Core v2` 的核心定位非常克制且明确：**它是一个面向高风控账号与敏感工作流的“故障闭环零泄漏安全代理内核（Fail-Closed Zero-Leak Security Proxy Core）”**。它围绕“绝不直连泄漏、绝不跨槽位串污、绝不篡改端到端加密、绝不漂移放行”四个工程不变量设计，适用于以下典型场景：

- **高风控 AI 账号与开发工具**：Claude / Anthropic、OpenAI / ChatGPT、Google Gemini / AI Studio 等；
- **跨境电商与支付风控隔离**：Amazon Seller Central、TikTok Shop、Shopify、Etsy、PayPal、Stripe 等；
- **多账号指纹浏览器安全底座**：为 AdsPower、HubStudio、BitBrowser、Camoufox 与独立 Profile 的 Chromium 提供带认证、独立熔断、独立出口钉扎的本机回环代理槽位。

### 我们明确 **不是** 什么（Non-Goals）

| 非目标 | 工程理由与红线 |
| --- | --- |
| **不是通用 VPN / “机场”订阅客户端** | 不追求海量协议花样、分流规则市场、广告过滤或全局 TUN 游戏加速；只保留受审计、可证明零泄漏的最小出站链路。 |
| **不是浏览器指纹伪装器** | 不篡改 Canvas / WebGL / Font / AudioContext / TLS JA3 指纹；指纹一致性交给专用指纹浏览器或独立浏览器 Profile，代理内核专注网络层隔离与出口确定性。 |
| **不自创密码学协议** | 传输加密 100% 复用标准 TLS 1.3（`rustls` + `aws-lc-rs`/`ring`）、HTTP/2（`h2`）、HMAC-SHA256 防重放与标准 SHA-256。 |
| **零 GPLv3 / LGPL / AGPL 依赖** | 自研核心包（`cm-proto`、`server-rs`、`gateway-rs`、`helper-rs`、`checks-rs`）全链路仅使用宽松许可 Rust Crate（MIT / Apache-2.0 / ISC / BSD）。 |
| **零 TLS MITM / 零自签根证书** | 绝不安装任何本地 CA，绝不解密业务 HTTPS 流量，100% 保留目标站点与客户端之间的端到端 TLS 与证书固定；域名校验仅通过只读窥视明文 TLS `ClientHello` SNI 完成。 |
| **零 Fake-GPS / 零对抗性 Google 抓取** | 不注入虚假地理坐标，不自动刷 Google 搜索或自动提交表单对抗风控；位置污染治理依靠隔离、阻断遥测与官方纠偏档案。 |

---

## 2. 减法 / 加法 / 重构矩阵

相比 0.6.2 与早期 0.7.0 过渡架构，`CM-Core v2` 通过严格的减法收敛攻击面，再通过加法与重构提供多槽位、多跳链路与出口健康治理能力。

| 维度 | 变更项 | 现状与目标 | 状态 |
| --- | --- | --- | --- |
| **减法** | 移除内嵌第三方 `mihomo` 主依赖路径 | 不再强依赖 ~15 万行 Go/GPLv3 `mihomo` 子进程、`nobody` 运行态、750ms 控制器轮询及两段式环回转发；`ExternalTunDriver` 仅作为外部兼容模式保留。 | `cm-core` v1 已具备替代底座，外部兼容模式保留 |
| **减法** | 消除“仅限 Claude”的内核硬编码 | 将原本耦合在核心逻辑里的 `api.anthropic.com` / `claude.ai` 等域名白名单抽离为可插拔 **Policy Pack** 模板，内核本身对业务品牌中立。 | v2 架构演进（`policy_packs.rs`） |
| **减法** | 禁止 Fake-IP / 伪造 DNS 应答与 TLS MITM | 强制远端 DNS 解析（SOCKS5 `ATYP=0x03`、`cm-tunnel` 域名首帧），禁止客户端本地解析业务域名，禁止任何本地 CA 解密。 | 已实施并持续强制 |
| **加法** | 多跳代理链（Multi-Hop Chaining） | 新增 `Socks5NodeConfig`、`HttpProxyNodeConfig` 及 2–4 跳 `ChainRouteConfig`，支持加密前置跳（如 `cm-tunnel`）连接静态住宅出口跳（SOCKS5 / HTTP CONNECT / Trojan），共享单一截止时间与同步断流。 | v2 实施中（`cm-proto::chain`、`ChainedOutboundDriver`） |
| **加法** | 出口钉扎守卫（`EgressGuard`） | 对每次探测与通道握手执行精确 IP、CIDR、ASN、国家/城市、数据中心标记、DNS 国家一致性与 Google 地区信号校验；缺失关键字段时 fail-closed 阻断。 | v2 实施中（`egress_guard.rs`） |
| **加法** | 多槽位并发隔离（`SlotManager`） | 支持 `1..=32` 个独立槽位（`HighRiskClean` / `Standard` / `Quarantine`），各自拥有独立端口、认证凭据、策略包、`Gate` 撤销围栏与 `TrafficMonitor`；熔断 Slot B 对 Slot A 零影响。 | v2 实施中（`slots.rs`） |
| **加法** | 反位置污染盾（`AntiLocationShield`） | 按 `Off` / `Standard` / `Paranoid` 三档阻断常见非业务位置遥测与 WebRTC STUN/TURN 泄漏目标，并输出诚实的移动端 GMS 共享域名边界声明。 | v2 实施中（`anti_location.rs`） |
| **加法** | IP 卫生账本与地区漂移检查 | 维护 `Unverified -> Healthy -> GeoDrifted/Compromised -> Quarantined -> RecoveryPending -> Healthy` 生命周期（默认 14 天冷却 + 连续 2 次干净检测毕业），配套 `checks-rs geo-drift` 与官方纠偏档案生成。 | v2 实施中（`ip_hygiene.rs`、`checks-rs/src/geo_drift.rs`） |
| **重构** | 跨平台 OS 隔离抽象（`OsIsolationBackend`） | 将 macOS PF + Santa 能力抽象为统一接口，新增跨平台免 root 的 `PortableLoopbackBackend`，并为 Windows WFP 与 Linux nftables/cgroup2 定义显式未实现的能力存根（`implemented: false`）。 | v2 实施中（`os_isolation.rs`） |
| **重构** | Config Digest V2 覆盖多跳链路 | 延续 [digest.rs](../gateway-rs/src/digest.rs) 的领域分离规范化 SHA-256，在 `cm-proto::chain` 中对每一跳的协议类型、地址、端口、SNI、SPKI、凭据/Key ID 及严格顺序执行 `digest_v2`。 | v2 实施中（`cm-proto::chain`） |

---

## 3. 总体架构图

下图展示从受保护应用/指纹浏览器到静态住宅出口的完整数据面与控制面隔离流水线：

```mermaid
flowchart TD
    subgraph Clients["客户端层（按槽位分层）"]
        A1["Slot A: HighRiskClean - 专用 Claude / Amazon / PayPal 指纹浏览器"]
        A2["Slot B: Standard - 日常 AI / 多工具工作区"]
        A3["Slot C: Quarantine - 观察 / 可疑出口 / 恢复验证"]
    end

    subgraph Iso["OS 隔离与接入层（OsIsolationBackend）"]
        MacOS["MacOsPfSantaBackend (已支持: PF gid=60000+uid + Santa 签名执行控制)"]
        Portable["PortableLoopbackBackend (已支持: 免 root 逐槽位认证回环监听)"]
        WinStub["WindowsWfpBackend (路线图存根: implemented=false)"]
        LinuxStub["LinuxNftablesCgroupBackend (路线图存根: implemented=false)"]
    end

    subgraph Core["CM-Core 单进程 Rust 内核（gateway-rs）"]
        subgraph SlotPipe["逐槽位独立流水线（1..=32 Slots，互不串污）"]
            Auth["逐槽位回环鉴权 (常量时间 Basic Auth / SOCKS5 RFC 1929)"]
            Gate["独立 Gate 原子撤销围栏与单调时钟租约"]
            Mon["独立 TrafficMonitor (Stage 1 硬 SSRF + Stage 4 非 MITM SNI 校验)"]
            Shield["AntiLocationShield (Off / Standard / Paranoid 位置遥测与 STUN 阻断)"]
            Pack["PolicyPack (claude_ai_strict / cross_border_ecommerce / ai_multi_provider / privacy_audit / custom)"]
        end

        EG["EgressGuard (精确 IP / CIDR / ASN / 国家城市 / 数据中心 / DNS / Google 漂移校验)"]
        Hygiene["IP Hygiene Ledger (0o600 原子持久化 + 14 天冷却 + 2 次干净毕业)"]

        subgraph Outbound["ChainedOutboundDriver（统一 OutboundDriver 接口，最多 4 跳）"]
            H0["Hop 0: 加密前置跳 (CmTunnelDriver TLS 1.3 + HTTP/2 mTLS/PSK 或 TrojanTls)"]
            H1["Hop 1..N: 出口跳 (Socks5Plain/Tls ATYP=0x03 或 HttpConnectDriver CONNECT)"]
        end
    end

    subgraph Relay["自建中转服务端（server-rs: cm-server）"]
        Srv["TLS 1.3 + HTTP/2 :443 (未鉴权静默回落静态伪装站)"]
        SSRF["远端 DNS 解析 + 二次防 SSRF (含 ::ffff:x.x.x.x) + 目标端口白名单"]
    end

    Exit["静态住宅出口 IP（Static Residential Exit）"]
    Net["目标服务 Internet（Amazon / TikTok Shop / Anthropic / OpenAI 等）"]

    A1 --> Iso
    A2 --> Iso
    A3 --> Iso
    MacOS --> Auth
    Portable --> Auth
    WinStub -.-> Auth
    LinuxStub -.-> Auth

    Auth --> Gate --> Mon --> Shield --> Pack --> EG
    Hygiene -.->|"HighRiskClean 准入门禁"| Gate
    EG -->|"通过钉扎"| H0
    H0 <==>|"TLS 1.3 + HTTP/2 (/ctrl + /tun)"| Srv
    Srv --> SSRF --> H1
    H1 --> Exit --> Net
    H0 -.->|"RevokeSession (0x05) 同步销毁上游流"| Srv
```

### 关键架构特征

1. **逐槽位故障域隔离**：每个槽位拥有独立的回环端口、独立的 `SlotCredential`（易失清零）、独立的 `Gate` 撤销围栏与独立的 `TrafficMonitor`。触发 Slot B 撤销时，Slot B 的全部连接与对应出站流立即被终止，而 Slot A 继续正常转发，零交叉污染。
2. **零字节出站前置裁决**：Stage 1（硬 SSRF/私网/保留地址封禁）、Stage 2（`Gate` 租约与健康准入）、Stage 2.5（`AntiLocationShield`）、Stage 3（`PolicyPack` 域名/端口规则）与 Stage 4（只读 TLS `ClientHello` SNI 一致性校验）**全部在拨号至任何上游之前执行**，命中阻断时上游发送字节数严格为 `0`。
3. **单一截止时间与远端 DNS**：无论是直连 `cm-tunnel` 还是 2–4 跳链路，全程共享一个基于单调时钟（`CLOCK_MONOTONIC`）的拨号截止时间，且目标域名始终以原始域名形式传给远端节点解析（`ATYP=0x03` / `TUN_ATYP_DOMAIN` / `CONNECT <host>:<port>`）。
4. **控制面与数据面严格分离**：现有 `console-v2.sock`（NDJSON v2，含 `traffic.snapshot`、`traffic.set_policy`、`traffic.kill_flow` 等 RPC，见 [console.rs](../gateway-rs/src/console.rs)）和 `proxy-panel.sock` 受对端内核凭证校验保护；`cm-server` 的 `/ctrl` 控制流（见 [wire.rs](../cm-proto/src/wire.rs)）负责心跳、出口属性通告（v2 兼容扩展 `egress_city` / `egress_isp`）与 `0x05 RevokeSession` 瞬时熔断。

---

## 4. 多跳代理链与 Config Digest V2 规范

### 4.1 多跳链路模型（`cm-proto::chain`）

针对跨境电商与高风控 AI 账号常见的“国内/本地 → 加密抗探测前置中转 → 静态住宅出口 IP”拓扑，`CM-Core v2` 将多跳链路作为一等公民建模：

- **节点类型扩展**：在原有 `CmNodeConfig`（`cm://`）、`TrojanNodeConfig`（`trojan://`）、`Socks5TlsNodeConfig` 基础上，新增：
  - `Socks5NodeConfig`：支持 TCP 或 TLS（`socks5://` / `socks5s://`），可选 RFC 1929 用户名/密码（`Drop` 时易失清零、`Debug` 脱敏），强制域名目标使用 `ATYP=0x03` 远端解析。
  - `HttpProxyNodeConfig`：支持 HTTP `CONNECT` over TCP 或 TLS（`http://` / `https://`），可选 Basic Auth（`Drop` 时易失清零、`Debug` 脱敏），严格拒绝 CRLF/CTL 注入、异常状态码与 `407` 凭据回显泄漏。
- **链路结构（`ChainRouteConfig`）**：
  - 由 `2..=4` 个有序跳点 `ChainHopConfig`（`CmTunnel` | `Trojan` | `Socks5` | `HttpProxy`）组成。
  - 典型合法拓扑示例：
    1. `CmTunnel (TLS 1.3 + HTTP/2, mTLS/PSK, SPKI pinned)` → `Socks5 (static residential exit, auth)`
    2. `CmTunnel (TLS 1.3 + HTTP/2)` → `HttpProxy (CONNECT, Basic Auth, static residential exit)`
    3. `TrojanTls (relay)` → `Socks5 (exit)`
  - **严格校验（Fail-Closed）**：拒绝空名称、非法端口（`0`）、非法主机名或含 CTL/CRLF 字符、非法 SPKI 摘要、跳数越界（`< 2` 或 `> 4`）、自环引用，以及显式禁止未加密出口误配（当策略标志要求加密前置跳时）。
- **执行语义（`ChainedOutboundDriver`）**：
  - 逐跳嵌套隧道拨号：`hop_0.dial_tcp(hop_1_target)` → 在返回的 `OutboundStream` 上直接执行 `hop_1` 的 SOCKS5 / HTTP CONNECT / Trojan 握手，直至最终目标。
  - 当 `hop_0` 为 `CmTunnel` 时，本机 `Gate` 撤销不仅终止所有本地活跃流，还同步经 `/ctrl` 向 `cm-server` 发送 `0x05 RevokeSession`，消除尾部数据泄漏窗口。
  - 对非首跳 `CmTunnel` 嵌套（若未显式支持嵌套 H2/TLS）采取**显式 fail-closed 报错**，绝不静默降级为直连。

### 4.2 Config Digest V2 规范化哈希

沿用 [digest.rs](../gateway-rs/src/digest.rs) 的领域分离（Domain-Separated）规范化设计，确保**任何语义变化（包括跳点顺序、凭据、SPKI、SNI、端口、协议类型）都会翻转摘要**，同时消除浅层排序或键顺序抖动导致的误报：

```text
digest_v2 = hex_lower(
    SHA-256(
        domain_tag || "\n" || canonical_json_bytes(payload)
    )
)
```

| 规则 | 规范要求 |
| --- | --- |
| **领域分离（Domain Separation）** | 不同对象类型使用独立域标签（如 [digest.rs](../gateway-rs/src/digest.rs) 已定义的 `cm-digest-v2:proxy-def`、`cm-digest-v2:managed-failover`、`cm-digest-v2:managed-config` 等，以及多跳链专用域标签），杜绝跨结构哈希碰撞复用。 |
| **键排序与深度** | 所有 JSON 对象键按 UTF-8 / Unicode 标量序在每一层嵌套递归排序，免疫 `preserve_order` 差异；严格限制最大嵌套深度与输入体积，拒绝非有限浮点数、重复键与嵌入式 `NUL` 字节。 |
| **数组顺序敏感** | 严格保留数组元素顺序——因此**交换 `hop_0` 与 `hop_1` 的顺序，或改变备用节点优先级，必定翻转 `digest_v2`**。 |
| **全字段覆盖（`ChainRouteConfig::digest_v2`）** | 覆盖每一跳的：协议类型（`kind`）、服务器地址（`server`）、端口（`port`）、`sni`、`spki`（公钥固定摘要）、认证凭据/密码或 `key_id`（原始凭据仅参与哈希输入，绝不回显到日志或摘要对象中）、路径前缀/传输标志以及严格跳点顺序。 |
| **零密钥泄露** | `digest_v2` 输出为单向 64 位小写十六进制 SHA-256，不包含也不反推任何密码、PSK 或私钥；UI、日志、`SlotSummary` 与 RPC 响应仅展示摘要值与 `configured: bool` 标志。 |

### 4.3 远端 SSRF 防护与 IPv4 映射 IPv6 收口

[ssrf.rs](../cm-proto/src/ssrf.rs) 与 `cm-server` 在每次远端 DNS 解析完成后对**每一个返回 IP** 执行二次检查（防 DNS Rebinding 攻击用户自身 VPS 内网），并在 v2 中严格强化以下检查：

- IPv4：拦截 `0.0.0.0/8`、`10.0.0.0/8`、`100.64.0.0/10`（CGNAT）、`127.0.0.0/8`、`169.254.0.0/16`（链路本地及云元数据）、`172.16.0.0/12`、`192.0.0.0/24`、`192.88.99.0/24`、`192.168.0.0/16`、多播与保留段。
- IPv6 与映射地址：**强制归一化 IPv4-mapped IPv6（`::ffff:x.x.x.x`）**，将 `::ffff:127.0.0.1`、`::ffff:169.254.169.254`、`::ffff:10.0.0.1` 等映射地址按对应 IPv4 规则拦截，同时阻断 `::1`、ULA `fc00::/7`、链路本地 `fe80::/10`、NAT64/SIIT 与云元数据地址（如 `fd00:ec2::254`）。
- 服务端可选配置目标端口白名单（`ServerConfig`）以及控制流 `ServerHello` / `Pong` 的可选 `egress_city`、`egress_isp` 字段（使用 `#[serde(default)]` 保持对 v1 客户端 100% 向后兼容）。

---

## 5. 威胁模型与安全不变量

| 威胁场景 | 防护机制 / 安全不变量 | 失败行为（Fail-Closed） | 诚实边界说明 |
| --- | --- | --- | --- |
| **本地恶意或普通程序蹭用代理端口** | macOS `MacOsPfSantaBackend` 限制 `gid = 60000+uid`；`cm_tcp_client_owner` 验身（见 [intercept.rs](../gateway-rs/src/intercept.rs)）；多槽位模式下强制逐槽位常量时间认证（`ct_eq`） | 直接丢弃套接字或返回无泄漏拒绝，0 字节转发 | `PortableLoopbackBackend`（免 root）无内核 GID 防火墙，依赖回环端口 + 强随机凭据认证 |
| **伪造 Host / Domain Fronting 绕过域名白名单** | Stage 4 只读窥视/重组 TLS `ClientHello`（上限 32 KiB，见 [intercept.rs](../gateway-rs/src/intercept.rs)），校验 SNI 与 `CONNECT <host>` 一致性 | 返回 `E_SNI_HOST_MISMATCH` 立即切断，0 字节到达上游 | **零 MITM**：不解密 TLS 内容，无法检查 HTTPS URL 路径（如 `www.googleapis.com/geolocation`）或 HTTP 请求体 |
| **DNS 泄漏 / Fake-IP 误判** | 客户端禁用业务域名本地解析，SOCKS5 强制 `ATYP=0x03`，`cm-tunnel` 传 `TUN_ATYP_DOMAIN`，`EgressGuard` 核对 DNS 解析国家一致性 | 拒绝非法目标或触发 `E_DNS_GEO_MISMATCH` 阻断 | macOS 无付费 NE 扩展时，系统守护进程（`mDNSResponder` / `trustd`）代发的查询无法被 PF 按 GID 直接拦截 |
| **节点静默切出口 / 住宅 IP 漂移或被污染** | `EgressGuard` 精确校验 IP/CIDR/ASN/国家/城市/数据中心/Google 地区信号；`IP Hygiene` 拦截 `GeoDrifted` / `Compromised` / `Quarantined` / `RecoveryPending` | 关键字段缺失时触发 `E_EGRESS_DATA_MISSING`；`HighRiskClean` 槽位拒绝绑定非 `Healthy` IP | 依赖周期性独立外部核验与控制流信号；探测不可用时标记 `unknown`，**绝不静默标记为 `clean`** |
| **本机断网后远端仍在收发（尾部窗口）** | 本机 `Gate` 撤销围栏立即切断写入并经 `/ctrl` 向 `cm-server` 发送 `0x05 RevokeSession` | 服务端销毁该会话全部上游 TCP 流，下游立即见 EOF / 0 尾字节 | 仅对支持控制流撤销的 `cm-tunnel` 首跳实现双端同步；纯第三方 SOCKS5/HTTP 出口仍由本地关闭套接字终止 |
| **中转节点主动探测 / Rogue CA 劫持** | `cm-tunnel` 使用 TLS 1.3 mTLS 或时间窗防重放 HMAC-SHA256 PSK + `pinned_spki_sha256` 公钥固定；未鉴权请求静默回落静态伪装站 | 校验失败绝不回传特征性 `401/403/407` 或私有响应头 | 仅针对 `cm-server` 生效；标准第三方节点协议依赖其自身 TLS 与证书校验 |
| **业务流量 TLS 伪造 / 凭证窃取** | 零本地根证书、零业务腿 TLS 篡改；禁止在业务连接中透传 `Proxy-Authorization`；`HTTP 407` 错误绝不泄漏上游密码 | 强制剥离/拒绝敏感认证头 | 不防护操作系统已遭 root/管理员沦陷或用户主动关闭浏览器沙箱的场景 |
| **内存与落盘凭据泄漏** | 所有私钥、PSK、代理用户名密码与槽位凭据实现 `Drop` 易失清零（`write_volatile`）、`Debug` 脱敏；配置文件原子写入 `0o600`（`O_CREAT|O_EXCL|O_NOFOLLOW` + `fsync` + `rename`），拒绝符号链接 | 父目录/权限/符号链接异常直接报错拒读拒写；日志、状态广播与 RPC 零秘密 | 无法对抗拥有物理内存转储或同权限调试器附加的攻击者 |
| **多跳 DNS Rebinding / SSRF 打入 VPS 内网** | `cm-server` 远端解析后二次校验全部 IP（含 `::ffff:x.x.x.x`），可选目标端口白名单 | 命中内网/保留/元数据地址立即回 `TUN_STATUS_POLICY_DENIED` | 管理员在 `cm-server` 侧显式放宽配置时需自行承担风险 |
| **跨槽位串污（位置/Cookie/出口）** | 每个槽位独立监听端口、认证凭据、`Gate`、`TrafficMonitor` 与绑定的出口/策略包 | 撤销/阻断 Slot B 不影响 Slot A；不同风险等级强行分层 | 应用层共用同一个浏览器 Profile、系统登录账号或实体手机 Wi-Fi/GPS 不在网络内核隔离范围内 |

---

## 6. 跨平台 OS 隔离路线图

`CM-Core v2` 通过 `OsIsolationBackend` 接口明确区分**当前已实现的隔离能力**与**路线图规划存根**，绝不夸大未在内核落地的平台能力：

| 后端 | 平台 | 当前状态 | 内核级出站封锁 | 进程归因 | 执行控制 | 多槽位组隔离 | 需要提权 | 真实边界说明 |
| --- | --- | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| **`MacOsPfSantaBackend`** | macOS | **已实现**（描述并封装现有 0.7.0 PF + Santa 模型） | 是（TCP/UDP） | 是（`cm_tcp_client_owner`） | 是（Santa 签名拦截） | 是（GID 保护组） | 是（仅极简 `cm-helper`） | 如 [NETWORK-ISOLATION-AUDIT.md](./NETWORK-ISOLATION-AUDIT.md) 实测记录：ICMP 非 TCP/UDP 协议与系统进程（`mDNSResponder`/`trustd`）代发查询不在 PF user/group 规则覆盖内。 |
| **`PortableLoopbackBackend`** | macOS / Linux / Windows | **已实现**（免 root 回环认证模式） | 否（无内核防火墙） | 否 | 否 | 逻辑隔离（独立端口 + 强认证） | **否** | 专为指纹浏览器（AdsPower / HubStudio / BitBrowser / Camoufox）设计；内核保证“凡经槽位端口进入的流量严格受控”，但无法阻止未配置代理的应用绕过直连。 |
| **`WindowsWfpBackend`** | Windows 10/11 | **路线图存根**（`implemented: false`） | 规划中（WFP Callout / ALE 过滤） | 规划中（AppID / 令牌归因） | 规划中（WDAC / 签名校验） | 规划中（Job/SID 隔离） | 是（管理员服务/驱动） | 当前仅输出诚实的能力描述符；尚未编写内核态 WFP 驱动或安装服务。 |
| **`LinuxNftablesCgroupBackend`** | Linux | **路线图存根**（`implemented: false`） | 规划中（`nftables` + `cgroup2` `socket` 匹配） | 规划中（`cgroup2` / `/proc`） | 规划中（可选 BPF/LSM） | 规划中（每槽位独立 `cgroup2` 路径） | 是（`CAP_NET_ADMIN`） | 当前仅输出诚实的能力描述符；尚未落地 `nftables` 规则自动下发或 cgroup 创建器。 |
| **Apple NetworkExtension**（可选远期） | macOS | **未启动**（需付费 Developer ID） | 可扩展至 ICMP / 系统代发 | `sourceAppAuditToken` / `sourceProcessAuditToken` | 协同 Santa | 可扩展 | System Extension | 需付费 Apple Developer ID（$99/年）与获批 `NETransparentProxyProvider` / `NEDNSProxyProvider` / `NEFilterDataProvider` entitlement；当前 ad-hoc 安装包不具备该能力。 |

---

## 7. 向后兼容性与验证基线

`CM-Core v2` 的所有演进严格遵守以下兼容性与验收约束：

1. **现有 0.7.0 底座不退化**：`cm-proto`、`server-rs`、`gateway-rs`、`helper-rs`、`checks-rs` 全部维持离线锁定构建（`--offline --locked`），零新增 GPL 依赖，零未审计外部 Crate。
2. **0.6.2 策略与协议零差异**：`compare_gateway.py` 57 个场景 / 1,488 步保持 0 diffs；原有 `e2e_cm_core_and_intercept.rs` 端到端测试继续全绿。
3. **JSON/RPC 字段前向兼容**：所有新增序列化字段（如 `ServerHello`/`Pong` 的 `egress_city`、`egress_isp`，以及 `traffic.snapshot` 中的 `location_telemetry_blocked_total`、`anti_location_level`）一律使用 `#[serde(default)]`，保证既有 Swift 客户端与历史状态文件无缝解码。
4. **严格验证原则**：无实测样本、超时或探测服务不可达时，一律返回 `unknown` / 报错，**绝不将未知状态伪装为通过**。
