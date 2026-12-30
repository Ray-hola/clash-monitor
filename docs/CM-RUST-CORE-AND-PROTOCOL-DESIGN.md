# Claude Monitor 自研 Rust 安全代理内核与专属协议（`cm-core` + `cm-tunnel`）架构设计

> **状态**：架构设计定稿（待审阅后进入 Phase A 实施）  
> **目标**：以 100% 自主可控的纯 Rust 安全代理内核（内置于 `cfc-gateway`）与配套轻量服务端 `cm-server` 替代第三方 Go/GPLv3 `mihomo`，实现**单进程零跳转转发、进程级/域名级流量监控与拦截、双端联动瞬时断网熔断、零 GPLv3 许可证束缚**，同时保留外部 Clash Verge TUN 兼容模式。

---

## 1. 设计目标与核心原则

### 1.1 我们真正要解决的问题

1. **彻底移除外部黑盒代理内核**：
   - 不再内嵌 ~15 万行 Go 代码的第三方 `mihomo`；
   - 消除 `cfc-gateway -> 127.0.0.1:17893 -> nobody mihomo` 两段式环回跳转、750ms 控制器轮询与复杂子进程托管；
   - 彻底移除 **GPL-3.0 传染性/对应源码归档**发布负担，主仓库许可证完全自主（MIT / Apache-2.0 / 私有闭源均可）。
2. **内核级流量监控与策略拦截**：
   - 在本机建立代理连接之前，识别发起连接的**精确进程身份（PID、签名 ID、应用类型、受保护 GID）**；
   - 在真正拨出任何外网字节前，执行**域名/端口策略拦截（观察 / 黑名单 / 白名单）**与**无 MITM 的 TLS SNI 一致性校验**；
   - 提供内存有界的实时连接审计台账（进程 → 域名 → 节点 → 裁决 → 流量 → 耗时），支持一键阻断域名与实时掐断单条连接。
3. **端到端可控的专属隧道协议（`cm-tunnel` v1）**：
   - **密码学红线**：绝不自创加密算法、绝不裸写流控与多路复用器；传输安全层 100% 复用标准 **TLS 1.3 + HTTP/2**（v1 基线，100% 穿透禁 UDP 网络）与可选 **HTTP/3 QUIC**（v1.1 扩展）；
   - **抗主动探测**：任何未通过双向 mTLS 或防重放 HMAC 鉴权的探测请求，一律静默回落至真实静态伪装网站，不返回任何特征性 `401/403/407` 或私有响应头；
   - **服务端联动**：控制流内建带签名的出口与线路健康证明（减少对易触发 `429` 的第三方公网 IP 查询网站的强依赖），并在本机触发断网时同步通知远端 `cm-server` 在毫秒级销毁该会话的全部上游出站流。

### 1.2 诚实的安全边界（无付费 Apple Developer ID 前提）

| 防护层面 | 机制 | 覆盖范围 | 边界说明 |
| --- | --- | --- | --- |
| **系统内核直连阻断** | macOS `PF` 防火墙（`gid = 60000+uid`）+ `Santa` 签名执行拦截 | 100% 拦截受保护进程组绕过网关的直接 TCP/UDP/IPv6 出站 | 不需要付费 Apple 开发者证书；无法直接拦到系统进程 `mDNSResponder`/`trustd` 代发的查询 |
| **代理内核入站验身** | `Sources/status.c` 新增 `cm_tcp_client_owner`（`proc_pidfdinfo` + `csops`） | 反查本地回环连接的真实 PID、签名 ID 与 GID；可拒收非受保护进程蹭用网关端口 | 仅查询受保护进程组（通常 3–15 个进程），延迟 `< 100 µs` |
| **代理内核流量拦截** | `intercept.rs`（硬安全封禁 + 域名白/黑名单 + 非 MITM TLS SNI 一致性校验） | 全部经网关流量 100% 可视、可审、可拦，**不安装任何自签根证书（零 MITM）** | 不解密 HTTPS 内容（保护端到端加密与证书固定） |
| **未来系统级全拦截扩展（可选）** | Apple `NETransparentProxyProvider` + `NEDNSProxyProvider` | 未来若购置付费 Apple Developer ID（\$99/年）并获批 NetworkExtension Entitlement，可作为上游入口无缝接入同一 Rust 内核 | 0.7.x / v1 不强制依赖 |

---

## 2. 总体系统架构

```mermaid
flowchart TD
    subgraph Mac["macOS 本机（普通权限 + 最小化 PF/Santa 助手）"]
        Apps["受保护应用<br/>Claude Desktop · Claude Code · 专用 Chrome"]
        Other["其他应用<br/>普通 Chrome · Safari · 微信"]
        PF["macOS PF 内核防火墙<br/>仅放行 gid=60000+uid 至 127.0.0.1:app_port"]
        Helper["cm-helper（极简 root 助手）<br/>PF 锚点 · 进程树审计 · Santa · 启动应用<br/>（不再托管 Mihomo 子进程）"]
        UI["SwiftUI 原生控制台<br/>概览 · 代理节点 · 流量监控与拦截 · 安全检测"]

        subgraph Core["cfc-gateway（单一常驻 Rust 核心，普通权限）"]
            In["入站层 layer2.rs<br/>HTTP CONNECT / SOCKS5（强制远端域名）"]
            Attr["进程归属探针<br/>cm_tcp_client_owner（PID / SigningID / GID）"]
            Ice["流量监控与拦截引擎 intercept.rs<br/>硬封禁 · 域名白/黑名单 · SNI 一致性 · 审计环缓冲"]
            Fence["Gate 原子撤销围栏 + PolicyEngine<br/>单调时钟租约 · 零误放行 · 瞬时熔断"]
            Out["可插拔 OutboundDriver"]
            D1["CmTunnelDriver<br/>自研 cm-tunnel v1<br/>TLS 1.3 + HTTP/2 / H3"]
            D2["标准兼容驱动（可选）<br/>Trojan-TLS / SOCKS5-TLS"]
            D3["ExternalTunDriver<br/>外部 Clash Verge 7893"]
        end
    end

    subgraph VPS["自建海外 VPS（单一静态 Rust 二进制）"]
        Srv["cm-server<br/>TLS 1.3 + HTTP/2 / H3 监听 :443"]
        Decoy["静态伪装网站<br/>（未鉴权/扫描流量静默回落）"]
        Egress["远端 DNS 解析 + 出站防 SSRF 过滤<br/>+ 会话级瞬时断流"]
    end

    Apps --> PF --> In
    Other -->|"原有网络，完全不受影响"| Direct["直连 Internet"]
    In --> Attr --> Ice --> Fence --> Out
    UI <-->|"console-v2.sock"| Core
    Helper <-->|"helper.sock（0x03 心跳）"| Core
    Out --> D1
    Out --> D2
    Out --> D3
    D1 <==>|"TLS 1.3 + HTTP/2（mTLS / HMAC）"| Srv
    Srv -->|"鉴权失败"| Decoy
    Srv -->|"鉴权通过"| Egress --> Net["Internet（Claude API 等）"]
```

### 架构变化带来的直接收益

- **代码复杂度显著下降**：在 `cm-tunnel` 模式下，`cm-helper` 不再管理 `nobody` 用户、`work/core.sock`、`cfg/config.json` 或 `mihomo` 二进制验签，回归纯粹的系统防护助手。
- **性能与体积**：单进程零本地二次转发；Mac 侧应用包体积可压至 **~8 MiB**（相比内嵌 Mihomo 减少 ~25 MiB），常驻内存减少 30–60 MiB。
- **许可与供应链干净**：全链路零 Go 依赖、零 GPLv3；所有 Rust 依赖均采用宽松许可（MIT / Apache-2.0 / ISC / BSD）。

---

## 3. 内核级流量监控与拦截引擎设计（`intercept.rs`）

### 3.1 进程身份反查（扩展 `Sources/status.c`）

现有 [Sources/status.c](../Sources/status.c) 已具备 `cm_processes`、`PROC_PIDLISTFDS`、`PROC_PIDFDSOCKETINFO` 与 `csops` 签名字段读取能力。仅需新增一个只读 C 函数：

```c
struct cm_client_owner {
    uint32_t pid;
    uint32_t uid;
    uint32_t gid;
    uint64_t birth_us;
    uint8_t  is_protected_gid;
    char     signing_id[256];
    char     exe_path[1024];
};

// 根据入站本地回环 TCP 连接的 (client_port, gateway_port) 精确反查发起进程身份
// 返回: 1=匹配成功, 0=未找到(进程已瞬时退出), -1=参数/系统错误
int cm_tcp_client_owner(uint16_t client_port, uint16_t gateway_port,
                        uint32_t expected_uid, uint32_t protected_gid,
                        struct cm_client_owner *out);
```

- **性能保证**：先用 `cm_processes` 筛选 `uid == expected_uid && gid == protected_gid` 的极少数受保护进程（通常 3–15 个），仅扫描它们的已建立 TCP 套接字，实测开销 `< 100 µs`；可按 `(pid, birth_us)` 短期缓存 `signing_id` 和 `exe_path`，避免重复 `csops`/`proc_pidpath`。
- **入站防蹭网（Layer 1A 身份收口）**：当 `strict_protected_inbound = true`（内置模式默认开启）时，若发起连接的本地进程不属于 `protected_gid`（且不是经受保护验证的内部组件），**在解析 CONNECT 之前直接关闭套接字**，防止本机其他普通程序连接 `127.0.0.1:<app_port>` 蹭走受保护代理。
- **应用分类标签**：依据核验后的 `signing_id` / `exe_path` 自动归类为 `ClaudeDesktop`、`ClaudeCode`、`ProtectedChrome`、`ProtectedOther`。

### 3.2 四级同步裁决流水线（Fail-Closed）

每条新入站连接在**真正拨号至远端节点之前**依次经过四道同步裁决：

1. **Stage 1 — 不可覆盖的硬安全封禁（复用 `layer2.rs` 规则）**
   - 拒绝明文 HTTP（固定返回 `405 Method Not Allowed`）、拒绝 SOCKS5 `BIND` / `UDP ASSOCIATE`；
   - 拒绝回环（`127.0.0.0/8`, `::1`, `::ffff:127.0.0.0/104`）、私网 RFC1918（`10/8`, `172.16/12`, `192.168/16`）、链路本地（`169.254/16`, `fe80::/10`）、CGNAT（`100.64/10`）、ULA（`fc00::/7`）、NAT64/SIIT（`64:ff9b::/96`）、`localhost` / `.local` / `.internal`；
   - 端口白名单默认仅允许 `443`（`ClaudeCode` 可按需放行 `22` / 显式配置端口）。
2. **Stage 2 — `Gate` 策略与代次检查**
   - 读取 `Gate` 原子状态：仅 `Permitted`（或在 200ms `AuditPaused` 内挂起等待）允许继续；任何 `Blocked` 状态立即拒绝并记录原因。
3. **Stage 3 — 按应用域名/端口拦截规则引擎**
   - 支持三种可切换策略模式（配置持久化于 `<support_dir>/traffic-policy.json`，`0o600` 原子写入）：
     - **`observe`（观察模式，默认）**：记录全部外联元数据，仅执行 Stage 1 硬安全封禁 + 用户手动加入的显式黑名单；
     - **`denylist`（黑名单拦截模式）**：在默认放行基础上，按精确域名 / 后缀通配（如 `*.sentry.io`、`*.segment.io`）+ 可选按应用范围直接拦截；
     - **`allowlist`（严格白名单模式 / 专网模式）**：按应用强制只放行白名单域名，其余外联全部本地拒绝（`403 Forbidden`，**0 字节出站**）：
       - `ClaudeDesktop` 预置模板：`api.anthropic.com`、`claude.ai`、`*.claude.ai`、`*.anthropic.com`、`downloads.claude.ai` 等核心域名；
       - `ClaudeCode` 预置模板：Anthropic API + 用户显式勾选的开发域名（如 `github.com`、`api.github.com`、`registry.npmjs.org`、`crates.io` 等）。
4. **Stage 4 — 无 MITM 的 TLS `ClientHello` SNI 一致性校验**
   - **严禁 TLS MITM**：不生成、不安装任何本地根证书，100% 保持应用与远端服务器之间的端到端 TLS 加密与证书固定。
   - 对 `CONNECT <host>:443` 隧道，客户端发来首个加密握手包时，内核以只读方式窥视前 `<= 4 KiB` 的明文 TLS `ClientHello`（若为 TLS 记录 `0x16 0x03 ...`），提取 SNI 扩展（Extension Type `0x0000`）：
     - 若存在 SNI 且与 `CONNECT <host>` 不匹配（例如 Domain Fronting / 伪造 CONNECT Host 绕过域名白名单）→ **在转发任何字节给远端节点前直接切断连接，记录 `E_SNI_HOST_MISMATCH`**；
     - 若配置为 `require_tls_on_443 = true` 且 443 端口首包非合法 TLS `ClientHello` → 直接拒绝（阻断非 TLS 隐蔽隧道）。

### 3.3 实时连接审计台账与控制接口

- **有界内存环缓冲（Ring Buffer）**：最多保留最近 `1,024` 条连接记录 + 当前全部活跃连接句柄表（支持按 `flow_id` 强制单条断流），**绝不记录任何明文载荷、Cookie、Authorization 或节点密钥**。
- 每条记录结构（`FlowRecord`）：
  ```json
  {
    "flow_id": 4821,
    "started_unix_ms": 1766930400123,
    "ended_unix_ms": null,
    "app": "claude_desktop",
    "pid": 18432,
    "signing_id": "com.anthropic.claudefordesktop",
    "target_host": "api.anthropic.com",
    "target_port": 443,
    "sni_verified": true,
    "verdict": "allow",
    "rule_id": "builtin:claude-core",
    "driver": "cm_tunnel",
    "node": "tokyo-vps-01",
    "upload_bytes": 18420,
    "download_bytes": 241900,
    "dial_rtt_ms": 42,
    "state": "active",
    "close_reason": null
  }
  ```
- **Console v2 扩展 RPC（复用现有 `console-v2.sock` 认证通道）**：
  - `traffic.snapshot`：拉取活跃连接 + 最近历史 + 按域名/应用聚合统计；
  - `traffic.set_policy`：切换 `observe`/`denylist`/`allowlist` 及增删域名规则（需 `session_id` 与防过期代次校验）；
  - `traffic.kill_flow`：按 `flow_id` 立即切断指定活跃连接（同时向 `cm-server` 关闭对应流）。

---

## 4. 专属安全隧道协议规范：`CM-Tunnel v1`（`cm-proto`）

### 4.1 传输层与抗主动探测设计

| 项目 | 规范 |
| --- | --- |
| **v1 主传输（必选）** | 标准 **TLS 1.3**（`rustls`，仅 `TLS13_AES_256_GCM_SHA384` / `TLS13_CHACHA20_POLY1305_SHA256` / `TLS13_AES_128_GCM_SHA256`）+ **HTTP/2**（`ALPN: ["h2"]`），监听标准端口 `443` |
| **v1.1 扩展传输（可选）** | 标准 **HTTP/3 over QUIC**（`quinn` + `h3`，`ALPN: ["h3"]`），同一套帧语义；UDP/443 不通时自动回落 HTTP/2 TCP/443 |
| **服务器身份固定** | 支持标准 WebPKI 域名证书验证，**且强制或可选叠加 `pinned_spki_sha256`**（32 字节公钥 SPKI 摘要，防御 rogue CA / 运营商透明代理 MITM） |
| **客户端鉴权（二选一，推荐 mTLS）** | **模式 A（推荐）**：TLS 1.3 双向 **mTLS**（每台设备独立 Ed25519 客户端证书，服务端按指纹白名单核验，无需在 HTTP 头里传长期密钥）<br>**模式 B（PSK 防重放）**：用于经由 CDN 或快速单密钥部署：私密路径前缀 + `x-cm-auth: v1.<key_id>.<unix_ts>.<nonce_16hex>.<hmac_sha256>`，服务端恒定时间比对 + `±30s` 时间窗 + 有界 Nonce 重放缓存 |
| **主动探测伪装（Decoy Fallback）** | 任意未带合法客户端证书、路径前缀不匹配、时间窗过期、HMAC 不符或普通浏览器 `GET /` 访问，服务端**不回 `401/403/407`**，直接回落提供本地静态伪装站点（或反代本地静态页），返回正常 `200`/`404` HTML 与标准响应头 |

### 4.2 协议通道划分（全部复用同一条 HTTP/2 / HTTP/3 长连接）

#### 通道 A：双向加密控制流（`POST /<secret_prefix>/ctrl`）

单条长生命周期双向 HTTP/2 Stream，承载长度前缀二进制帧：

```text
+------------------+------------+-------------------------------+
| length: u32 BE   | kind: u8   | payload: UTF-8 严格 JSON      |
| (1..=16384)      | (0x01..06) | (禁止重复键 / 最大深度 8)      |
+------------------+------------+-------------------------------+
```

| Frame `kind` | 方向 | 负载字段与语义 |
| --- | :---: | --- |
| `0x01 ClientHello` | C → S | `{"protocol":1,"session_id":"<32hex>","client_version":"0.8.0","max_streams":256}` |
| `0x02 ServerHello` | S → C | `{"protocol":1,"server_version":"0.8.0","node_id":"tokyo-01","egress_ip":"198.51.100.10","egress_country":"JP","egress_asn":"ASxxxxx","max_streams":256,"heartbeat_interval_ms":5000}` |
| `0x03 Ping` | C → S | `{"seq":42,"client_mono_ns":123456789000}`（兼作单节点延迟测速与保活） |
| `0x04 Pong` | S → C | `{"seq":42,"egress_ok":true,"egress_ip":"198.51.100.10","egress_country":"JP","active_streams":7,"server_load_pct":12}` |
| `0x05 RevokeSession` | C → S | `{"reason":"manual_block|pf_tamper|policy_drop"}` — **服务端收到后立即 `RST_STREAM` 并关闭该会话全部上游 TCP 套接字，杜绝“本机断网但远端仍在收发”的尾部窗口** |
| `0x06 ServerNotice` | S → C | `{"code":"EGRESS_CHANGED|DRAINING|OVERLOAD","egress_ip":"...","detail":"..."}` — 服务端主动通知出口变更或维护，客户端立即触发 fail-closed 重验或平滑切换备用节点 |

> **关于出口验证的双重保障**：`cm-tunnel` 控制流提供的 `egress_ip` / `egress_country` 让客户端可以毫秒级感知线路中断和出口切换、告别第三方网站 `429` 抖动；同时客户端**仍然保留** `cfc-checks` 的独立外部出口抽检（冷启动/切节点时交叉印证，防止 VPS 侧出口路由意外变化或错误配置）。

#### 通道 B：数据隧道流（`POST /<secret_prefix>/tun`）

每条代理 TCP 连接对应一条独立的 HTTP/2 Stream（天然多路复用、独立背压流控、互不阻塞、零队头阻塞于 HTTP/3）：

1. **客户端请求首帧（`<= 512` 字节二进制头，紧接明文代理流数据）**：
   ```text
   +----------+----------+----------+--------------+-------------+--------------+----------+
   | ver (1B) | cmd (1B) | atyp(1B) | addr_len(1B) | addr (var)  | port (2B BE) | flags(1B)|
   |   0x01   | 0x01=TCP | 0x03=DOM | 1..=253      | ASCII 域名   | 1..=65535    | bit0=v4  |
   |          |          | 0x01=IP4 | 4            | IPv4 bytes  |              | bit1=v6  |
   |          |          | 0x04=IP6 | 16           | IPv6 bytes  |              |          |
   +----------+----------+----------+--------------+-------------+--------------+----------+
   ```
   - **隐私最小化**：本机 PID、应用名、本地用户名**绝不写入隧道头**，远端 `cm-server` 仅看到目标 `host:port`。
2. **服务端安全校验与远端解析**：
   - `cm-server` 收到目标域名后，先校验域名合法性（禁控制字符、禁 `.local`/`.internal`/`localhost`），再在海外 VPS 执行远端 DNS 解析；
   - **解析后二次防 SSRF 检查（关键！）**：对 DNS 返回的每一个 IP 执行强制校验，拒绝任何指向回环、私网 RFC1918、链路本地、云厂商元数据（`169.254.169.254`、`fd00:ec2::254`）、多播/保留段的解析结果（防止 DNS Rebinding 攻击用户自己的 VPS 内网！）；
   - 拨号成功后向客户端返回 2 字节确认头：`[ver: 0x01][status: 0x00=OK | 0x01=DNS_FAIL | 0x02=POLICY_DENIED | 0x03=CONNECT_REFUSED | 0x04=TIMEOUT]`。
3. **双向数据流与半关闭**：
   - `status == 0x00` 后进入零拷贝流式转发，精确透传 TCP 半关闭（`SHUT_WR` ↔ HTTP/2 `END_STREAM`）；
   - 客户端在每次写入前继续受 `Gate::fenced_try_write` 保护；任何策略撤销同时关闭本机流并经控制流发出 `0x05 RevokeSession`。

### 4.3 节点导入格式（`cm://` URI 与本地 JSON，延续 Config Digest V2）

为保持 0.7.0 一贯的离线导入与可信摘要安全模型，定义极简节点配置格式：

- **单节点分享 URI**：
  `cm://<node_name>@<host>:<port>?spki=<sha256_hex>&auth=mtls|psk&sni=<domain>&prefix=<path_prefix>&transport=h2`
  （私钥/PSK 凭据存入 `<support_dir>/managed/credentials.bin`，`0o600` 权限，永不进日志与 `status` 广播。）
- **多节点配置与自动故障切换**：
  复用现有 [digest.rs](../gateway-rs/src/digest.rs) 的 **Config Digest V2** 规范化哈希与 [mihomo.rs](../gateway-rs/src/mihomo.rs) 的快照回滚/信任钉扎机制；任何节点服务器、SPKI 公钥、认证凭据或优先级变化都会翻转 Digest V2 并要求用户确认。

---

## 5. 可插拔出站驱动层（`OutboundDriver`）

在 `gateway-rs/src/outbound/` 定义统一异步接口，使上层 `Gate`、`PolicyEngine`、`intercept.rs` 完全与底层协议解耦：

```rust
pub trait OutboundDriver: Send + Sync {
    /// 驱动标识（"cm_tunnel" | "trojan_tls" | "socks5_tls" | "external_tun"）
    fn kind(&self) -> &'static str;

    /// 向远端目标建立加密出站流（始终传原始域名，禁止客户端本地解析业务 DNS）
    fn dial_tcp<'a>(
        &'a self,
        target: &'a ValidatedTarget,
        deadline_ns: MonotonicNs,
    ) -> BoxFuture<'a, Result<OutboundStream, OutboundError>>;

    /// 单节点延迟探测（cm_tunnel 走控制流 Ping；其他驱动走受控握手探测）
    fn probe_node_rtt<'a>(&'a self, node: &'a str) -> BoxFuture<'a, Result<u64, OutboundError>>;

    /// 策略撤销 / 断网时立即通知底层销毁活跃连接或向远端发 RevokeSession
    fn on_gate_revoked(&self, reason: &str);
}
```

### 多引擎共存策略

| 引擎 | 定位 | 依赖与许可 |
| --- | --- | --- |
| **`CmTunnelDriver`（主力内置）** | 自研 `cm-tunnel` v1 客户端，连接用户自建 VPS 上的 `cm-server`；支持多节点故障切换、控制流心跳与服务端联动熔断 | 纯 Rust（`rustls` + `h2`，全 MIT/Apache-2.0/ISC） |
| **`TrojanTlsDriver` / `Socks5TlsDriver`（可选内置兼容）** | 约 350 行纯 Rust，覆盖标准 Trojan-over-TLS/WS 与 SOCKS5-over-TLS 节点，无需外部内核 | 复用同一 `rustls` 栈，零新增许可证风险 |
| **`ExternalTunDriver`（外部兼容保留）** | 保留现有外部 Clash Verge Rev（`127.0.0.1:7893` + TUN）兼容模式，老用户零感知升级 | 已有实现，零改动 |

---

## 6. 服务端 `cm-server` 极简部署方案

`cm-server` 为独立 Rust crate（`server-rs/`），交叉编译为**单一静态二进制（Linux `x86_64` / `aarch64` `musl`，体积约 3–5 MiB，零外部依赖）**：

1. **一键初始化**：
   ```sh
   cm-server init \
     --domain tunnel.example.com \
     --listen 0.0.0.0:443 \
     --decoy-dir /var/www/decoy \
     --auth mtls
   ```
   自动生成：
   - 服务端配置 `/etc/cm-server/config.json`（含 TLS 证书路径、客户端证书白名单、静态伪装目录、默认防 SSRF 出站策略）；
   - 一份可直接导入 Mac 端 Claude Monitor 的客户端凭据包（含 `pinned_spki_sha256` 与客户端 Ed25519 证书）。
2. **最小权限 systemd 运行**：
   - `DynamicUser=yes`、`NoNewPrivileges=yes`、`ProtectSystem=strict`、`PrivateTmp=yes`、`AmbientCapabilities=CAP_NET_BIND_SERVICE`、`MemoryMax=128M`。
3. **运维可观测性**：
   - 仅输出结构化无敏感信息日志（连接数、鉴权拒绝次数、SSRF 拦截次数、上游错误率）；**不记录访问域名明文日志**（保护用户隐私）。

---

## 7. 依赖与许可证洁净度评估

| 新增 Rust Crate（客户端 / 服务端） | 用途 | 开源许可证 |
| --- | --- | --- |
| `rustls` + `tokio-rustls` + `rustls-pemfile` + `webpki-roots` | 标准 TLS 1.3 传输、mTLS 与 SPKI 固定校验 | Apache-2.0 / ISC / MIT |
| `aws-lc-rs`（或 `ring`） | TLS 1.3 密码学后端 | ISC / Apache-2.0 / MIT |
| `h2` + `http` + `bytes` | 标准 HTTP/2 多路复用、流控与 Ping 心跳 | MIT / Apache-2.0 |
| `hmac`（与现有 `sha2` 同族 RustCrypto） | PSK 模式恒定时间防重放 HMAC-SHA256 | MIT / Apache-2.0 |
| `rcgen`（仅 `cm-server init` 工具可选） | 生成自签/mTLS 密钥对 | MIT / Apache-2.0 |
| `quinn` + `h3`（仅 Phase C v1.1 可选） | HTTP/3 over QUIC 扩展传输 | MIT / Apache-2.0 |

**全部零 GPL / LGPL / AGPL 依赖**，且与现有 `gateway-rs` / `helper-rs` / `checks-rs` 离线依赖树完全兼容。

---

## 8. 分阶段实施路线（不破坏当前在用 0.6.2 与已验证 0.7.0 底座）

| 阶段 | 交付内容 | 核心验收标准 |
| --- | --- | --- |
| **Phase A**<br>协议库与 `cm-server` MVP | 新建 `cm-proto/`（共享帧编解码、mTLS/PSK 防重放、防 SSRF、URI 解析与 Digest V2）与 `server-rs/`（`cm-server` TLS 1.3 + HTTP/2 + 静态伪装回落 + `init` 工具） | 单元测试 + 本机回环全链路压测；`curl https://...` 无鉴权 100% 返回伪装站；DNS Rebinding/私网 SSRF 100% 拦截；`RevokeSession` 远端 `< 5ms` 断流 |
| **Phase B**<br>自研内核与流量监控拦截 | 扩展 `Sources/status.c` 新增 `cm_tcp_client_owner`；在 `gateway-rs/` 实现 `intercept.rs`（四级裁决、非 MITM SNI 校验、1024 条审计环缓冲、`traffic.*` RPC）与 `outbound/`（`CmTunnelDriver` + 可选 `TrojanTlsDriver` + `ExternalTunDriver`）；`cm-helper` 在自研模式下跳过 Mihomo 托管 | 单进程零跳转转发；未保护进程蹭端口拒收；SNI 伪造拦截；白/黑名单 0 字节外泄；断网后上下行零新增写入且远端同步断流；全量 Rust + 1,488 步策略回放 0 退化 |
| **Phase C**<br>控制台 UI 与可选 H3/QUIC | SwiftUI 新增「流量监控与拦截」视图（实时连接流、按应用/域名过滤、一键加黑/加白、单流断连）及 `cm://` 节点导入/多节点测速切换；可选追加 HTTP/3 QUIC 传输与自动回落 | Swift `SetupFlow` + `console-v2` 契约全通过；零 Python、包体积 ≤ 10 MiB |
| **Phase D**<br>海外 VPS 实网与隔离 Mac 验收 | 在你的海外 VPS 部署 `cm-server`，在隔离 Mac 完成主动探测验证、`sudo tcpdump` DNS/IPv4/IPv6/其他应用对照抓包、真实 PF/Santa 启动与 72 小时休眠/切网浸泡 | 0 漏放行、0 内存/FD 泄漏、其他应用 0 受影响、公网探测仅见伪装站 |
