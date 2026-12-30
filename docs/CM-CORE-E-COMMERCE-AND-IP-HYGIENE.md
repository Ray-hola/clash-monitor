# 跨境电商与高风控账号隔离及 IP 卫生运维指南（Airlock Core）

> **适用范围**：**Airlock Core**（内部代号 `CM-Core v2`）多槽位代理隔离、指纹浏览器接入、反位置污染（Anti-Location-Poisoning）与静态住宅 IP 卫生治理（`Claude Monitor` 等上层产品共用同一通用内核）  
> **关联文档**：[CM-CORE-V2-ARCHITECTURE.md](./CM-CORE-V2-ARCHITECTURE.md) · [CM-RUST-CORE-AND-PROTOCOL-DESIGN.md](./CM-RUST-CORE-AND-PROTOCOL-DESIGN.md) · [NETWORK-ISOLATION-AUDIT.md](./NETWORK-ISOLATION-AUDIT.md)

---

## 1. 为什么跨境电商与 AI 高风控账号需要“零泄漏 + 防串污 + 出口钉扎”

无论是跨境电商卖家账号（**Amazon Seller Central**、**TikTok Shop**、**Shopify**、**Etsy**、**PayPal**、**Stripe**）还是高风控 AI 账号（**Claude**、**OpenAI / ChatGPT**、**Google Gemini**），平台风控引擎关注的往往不只是“IP 属地是不是美国/日本”，而是以下四类硬信号：

1. **真实出口意外漂移与泄漏**：哪怕只有 1 次 DNS 泄漏、WebRTC STUN 暴露局域网/国内公网 IP、或代理断线瞬间直连重发，都足以触发高危关联或二次审核。
2. **跨账号 / 跨环境串污（Cross-Contamination）**：A 店铺的住宅 IP 被日常刷视频、国内 App、移动设备后台定位服务或其他高风险账号复用，导致 IP 画像迅速劣化（例如变成共享池、被 Google 标记为中国/香港、ASN 信誉下降）。
3. **伪造 IP / Fake-IP / TLS MITM 的副作用**：
   - 本地 Fake-IP 模式容易导致连接复用异常、域名归属错乱、本地探测误判；
   - 安装自签根证书做 TLS MITM 会破坏目标站点的端到端加密与证书固定（Certificate Pinning），部分桌面客户端与浏览器甚至直接拒绝握手或标记异常环境；
   - 依赖未钉扎的动态轮换机场节点，会让同一账号在短时间内跨 ASN、跨城市、跨数据中心跳跃。
4. **“静态住宅出口”本身不等于永久安全**：即使是独享静态住宅 IP，如果上游 ISP 的 Geofeed 未更新、前任租户曾长期在本地设备开启 Google 位置报告，或同一局域网设备反复向位置集群发送混合信号，IP 依然可能发生 **Geo-Drift（地区漂移 / “送中”）**。

因此，正确的工程策略是：**用 `CM-Core v2` 做严格的网络层零泄漏与出口确定性守卫，用指纹浏览器/独立 Profile 做环境层隔离，用分层槽位保护干净 IP，用官方流程修复异常 IP。**

---

## 2. 多槽位分层策略与指纹浏览器集成指南

### 2.1 风险分层模型（`SlotTier`）

`CM-Core v2` 支持 `1..=32` 个并发独立槽位（`slots.rs`），每个槽位绑定独立的回环端口、独立的常量时间认证凭据、独立的 `Gate` 撤销围栏、独立的 `TrafficMonitor`、策略包与出口钉扎规则：

| 风险层级（`SlotTier`） | 典型用途 | 推荐 `PolicyPack` | 推荐 `AntiLocationLevel` | 准入门禁与 IP 要求 |
| --- | --- | --- | --- | --- |
| **`HighRiskClean`**（Tier 1 洁净高风控） | Amazon 主店、TikTok Shop、PayPal、主力 Claude Pro / API 控制台 | `cross_border_ecommerce` 或 `claude_ai_strict` | `Paranoid`（电商）/ `Standard`（AI） | **严格 fail-closed**：仅允许 `IP Health = Healthy` 的独享静态住宅 IP；**拒绝** `GeoDrifted`、`Compromised`、`Quarantined`、`RecoveryPending`（及严格模式下的 `Unverified`） |
| **`Standard`**（Tier 2 日常工作） | 多 AI 协作工具、一般开发/SaaS 账号、非核心浏览器 | `ai_multi_provider` 或 `privacy_audit` | `Standard` | 允许经核验的常规静态或高信誉节点，绝不与 Tier 1 共享同一高价值静态住宅出口 |
| **`Quarantine`**（Tier 3 隔离观察） | 新采购未验 IP、发生漂移待恢复的 IP、移动端或杂项测试流量 | `privacy_audit` | `Standard` / `Off`（按排障需要） | **完全物理/逻辑隔离**；禁止在该槽位登录任何 Tier 1 核心商业或主力 AI 账号 |

> **关键隔离保障**：当你在控制台停止或撤销 **Slot B** 时，内核仅销毁 Slot B 的 `Gate`、监听连接与对应出站流；**Slot A 保持 100% 在线且零中断**。

### 2.2 槽位映射到指纹浏览器（AdsPower / HubStudio / BitBrowser / Camoufox / 独立 Chromium）

所有槽位均通过本机回环地址 `127.0.0.1:<port>` 暴露（免 root 的 `PortableLoopbackBackend` 即可使用；macOS 下若需要进程级防绕过，可配合 `MacOsPfSantaBackend`）：

| 示例槽位 | 本机回环入口 | 协议建议 | 推荐认证 | 绑定出口与浏览器 |
| --- | --- | --- | --- | --- |
| **Slot A**（`us-amazon-01`） | `127.0.0.1:18101` | `SOCKS5h`（优先，强制远端 DNS）或 `HTTP CONNECT` | 启用逐槽位 `require_proxy_auth`（独立用户名/强密码） | 独享静态住宅 US #1 → AdsPower Profile A |
| **Slot B**（`uk-tiktok-01`） | `127.0.0.1:18102` | `SOCKS5h` 或 `HTTP CONNECT` | 启用逐槽位 `require_proxy_auth` | 独享静态住宅 UK #1 → HubStudio / BitBrowser Profile B |
| **Slot C**（`claude-dev-01`） | `127.0.0.1:18103` | `SOCKS5h` 或 `HTTP CONNECT` | 启用逐槽位 `require_proxy_auth` | 独立高信誉 US/JP 节点 → Camoufox / 独立 Chromium Profile C |

> 提示：通过 `export_browser_integration(slot_id)` 获取的 `BrowserIntegrationBundle` **默认脱敏**——仅包含回环 URI（`http://127.0.0.1:<port>`、`socks5h://127.0.0.1:<port>`）、认证用户名、`password_configured: bool` 以及推荐策略 JSON，**绝不在默认快照或日志中明文暴露密码**。

#### 各主流指纹浏览器接入要点

- **AdsPower / HubStudio / BitBrowser**：
  1. 代理类型选择 **SOCKS5**（若工具要求区分远端 DNS，优先选远程解析 / `socks5h`）或 **HTTP**；
  2. 主机填 `127.0.0.1`，端口填对应槽位端口，填入该槽位专属用户名/密码；
  3. 确认浏览器自身的“绕过列表 / Bypass List”为空或不包含业务域名；
  4. **开启 WebRTC 禁用非代理 UDP（Disable / Proxy-only）** 与禁止地理位置弹窗；
  5. **时区、语言、经纬度应与出口 IP 所在国家/城市保持一致**，但切勿开启浏览器自带的“伪造 GPS 高频上报”功能去刷地图类服务。
- **Camoufox（基于 Firefox 隔离环境）**：
  - 将代理设置为 `127.0.0.1:<port>`（SOCKS5），确保开启 **Proxy DNS when using SOCKS v5**（`network.proxy.socks_remote_dns = true`），并限制 WebRTC 仅走代理。
- **独立 Profile 的 Chromium / Chrome**：
  - 使用独立的 `--user-data-dir`，切勿复用日常浏览器的 Profile；
  - 配合下节的推荐企业策略 JSON 与启动参数，避免地理位置、预测预解析与非代理 UDP 泄漏。

### 2.3 推荐 Chromium 防地理定位与防 WebRTC 泄漏策略

`AntiLocationShield` 可直接导出以下推荐 Chromium 策略（Managed Policy JSON），用于独立浏览器环境：

```json
{
  "DefaultGeolocationSetting": 2,
  "WebRtcIPHandlingPolicy": "disable_non_proxied_udp",
  "NetworkPredictionOptions": 2,
  "BuiltInDnsClientEnabled": false,
  "AlternateErrorPagesEnabled": false
}
```

| 策略项 | 作用 |
| --- | --- |
| `"DefaultGeolocationSetting": 2` | 默认拒绝所有网站读取浏览器地理定位 API（HTML5 Geolocation）。 |
| `"WebRtcIPHandlingPolicy": "disable_non_proxied_udp"` | 禁止 WebRTC 通过非代理 UDP（STUN/TURN）探出真实公网或局域网 IP。 |
| `"NetworkPredictionOptions": 2` | 关闭 DNS 预解析与页面预连接，防止未经策略裁决的提前外联。 |
| `"BuiltInDnsClientEnabled": false` | 禁用浏览器自带异步 DNS 客户端绕开系统/代理域名解析路径。 |
| `"AlternateErrorPagesEnabled": false` | 避免失败导航时向第三方纠错服务发送域名元数据。 |

常见搭配启动参数（按平台浏览器策略酌情启用，注意**不要使用 `--no-sandbox`**）：

- `--proxy-server=socks5://127.0.0.1:<port>`（配合 `--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"` 可强制禁止 Chromium 本地解析任何非回环域名）
- `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`
- `--disable-features=WebRtcHideLocalIpsWithMdns`（按需评估是否需要）

> **安全提醒**：请始终保留浏览器原有进程沙箱。如 [NETWORK-ISOLATION-AUDIT.md](./NETWORK-ISOLATION-AUDIT.md) 记录，切勿为了绕过兼容问题而使用 `--no-sandbox`。

---

## 3. Google `.hk` / 中国地区漂移（“送中”）根因分析

很多跨境卖家和 AI 用户会遇到一个经典现象：MaxMind、IPinfo、Cloudflare 都显示静态住宅 IP 在美国或日本，但打开 Google 搜索却自动跳到 `google.com.hk` 或返回中国区服务，甚至部分依赖 Google 地理风控的服务拒绝访问。

### 核心根因：GLS 设备位置聚类（Google Location Services Clustering）

Google 并非单纯依赖 WHOIS 或 MaxMind 商业库来判断某个 IP 的国家，它有一套庞大的**设备观测聚类模型（GLS）**：

```mermaid
flowchart LR
    D1["携带真实 GPS / Wi-Fi BSSID / 基站 MCC 的移动设备"] -->|"连接同一个出口 IP"| IP["静态住宅 / 代理出口 IP"]
    D2["后台 GMS / 位置历史 / 系统位置报告进程"] -->|"高频上报坐标 + 来源 IP"| GLS["Google 位置聚类引擎 (GLS)"]
    IP -->|"观测到的 IP 地址"| GLS
    GLS -->|"统计多数设备物理坐标落在中国/香港"| Drift["IP 被重新标记为 HK / CN（Geo-Drift / 送中）"]
    Drift --> Impact["Google 搜索跳 .hk · YouTube/Gemini/地区服务受限"]
```

导致漂移的典型诱因包括：

1. **同一出口 IP 连接过中国大陆实体手机/平板**：Android GMS 或开启“位置服务/位置历史”的 App 会把真实的 GPS、周边国内 Wi-Fi BSSID、蜂窝基站 MCC（460）与当前代理公网 IP 关联上报；即使浏览器没有开定位，后台系统服务仍在静默上报。
2. **共享节点污染**：哪怕你本人非常注意，只要同一出口 IP 池里混入了大量开启位置上报的国内终端，几个周期内就足以把整个 IP 或相邻 `/24` 网段“送中”。
3. **前任租户遗留历史**：新购买的“静态住宅 IP”如果之前曾被用作代理池或手机农场出口，可能一上手就已处于 `GeoDrifted` 状态——这就是为什么新 IP 必须先进入 `Unverified` / `Quarantine` 完成基线核验。
4. **ISP Geofeed 滞后或错配**：部分住宅/商业宽带 ISP 转移 IP 段后未及时更新 RFC 8805 Geofeed 或 WHOIS 登记地，导致多个 IP 库给出矛盾结论。

---

## 4. 反位置污染盾（`AntiLocationShield`）与诚实技术边界

### 4.1 三档保护模式（零 MITM，拨号前阻断）

`CM-Core v2` 在 Stage 2.5（拨号至上游之前，0 字节出站）内置了零 MITM 位置遥测与泄漏阻断引擎（`anti_location.rs`），覆盖以下类别：

- **Google 位置报告/历史域名**：如 `locationreporting-pa.googleapis.com`、`locationsharing-pa.googleapis.com`、`locationhistory-pa.googleapis.com`、`geomobileservices-pa.googleapis.com`、`location.googleapis.com`、`footprints-pa.googleapis.com`、`userlocation.googleapis.com` 等（`Paranoid` 档额外收紧如 `maps.googleapis.com` 等高风险定位相关域名）。
- **Apple 位置服务域名**：如 `gs-loc.apple.com`、`gs-loc-cn.apple.com`、`ls.apple.com`、`gsp-ssl.ls.apple.com`、`cl1.apple.com`–`cl5.apple.com`、`iphone-ld.apple.com`、`locationd.apple.com`。
- **Mozilla / Microsoft 定位服务**：如 `location.services.mozilla.com`、`inference.location.live.net`、`locator.svc.cloud.microsoft`。
- **国内地图/定位 SDK**：如 `loc.map.baidu.com`、`api.map.baidu.com`、`restapi.amap.com`、`apilocate.amap.com`、`apis.map.qq.com`、`lbs.map.qq.com`、`loc.map.qq.com`。
- **WebRTC STUN / TURN 泄漏目标与端口**：如 `3478`、`5349`、`19302`、`19305` 及 `stun.l.google.com`、`stun1`–`stun4.l.google.com`、`global.stun.twilio.com`、`stun.cloudflare.com` 等。

| 档位（`AntiLocationLevel`） | 行为说明 | 适用场景 |
| --- | --- | --- |
| **`Off`** | 仅保留 Stage 1 硬 SSRF 与 Stage 4 SNI 校验，不拦截位置遥测域名与 STUN。 | 临时排障或明确需要地图/实时音视频的 `Quarantine` / 隔离测试槽位。 |
| **`Standard`**（默认推荐） | 拦截明确的位置上报遥测域名、国内定位 SDK 与常见 STUN/TURN 泄漏目标，避免误伤常规核心业务（`api.anthropic.com`、`claude.ai`、`amazon.com` 等）。 | `HighRiskClean` AI 账号与 `Standard` 日常工作槽位。 |
| **`Paranoid`** | 在 `Standard` 基础上进一步收紧地图/定位周边接口与所有常见 STUN/TURN 端口，最大化减少被动位置信号出站。 | `HighRiskClean` 跨境电商（Amazon / TikTok Shop / PayPal）核心店铺槽位。 |

> **防误杀保证**：阻断列表经过精细维护与单元测试校验，**绝不使用宽泛通配符误伤 `api.anthropic.com`、`claude.ai` 或 `amazon.com` 等业务主站域名**。

### 4.2 诚实的技术边界披露：为什么移动设备 GMS 共享域名无法靠零 MITM 100% 拦尽

我们必须如实披露一个**物理层面的密码学边界**：

在 **iOS / Android 移动设备**上，Google Play Services（GMS）与部分系统服务会通过**与正常业务共享的 HTTPS 域名**（例如 `www.googleapis.com/geolocation`、`www.googleapis.com` 其他子路径，或复用 HTTP/2 连接的通用 Google 端点）上报位置信息。

- **在坚持零 MITM（不安装本地自签根证书、不解密 HTTPS）的前提下**，代理内核只能看到 TCP 目标、DNS 域名与 TLS `ClientHello` SNI（即 `www.googleapis.com`），**物理上无法在不破坏端到端加密的情况下区分路径是 `/geolocation` 还是正常业务 API**。
- 如果一刀切封禁 `www.googleapis.com`，会直接打断正常登录、OAuth 与云端 API；如果放行，则无法保证移动设备不会通过共享域名回传位置信息。

**因此，在不做 TLS MITM 的前提下，真正 100% 可靠的解法不是“抓包猜路径”，而是严格的 Tier-1 / Tier-2 / Tier-3 槽位分离**：

1. **绝不**将安装有中国区 SIM 卡、开启真实 GPS / 位置服务的实体手机连接到 `HighRiskClean`（Tier 1）的独享静态住宅出口；
2. 移动端杂项流量或测试流量一律归入 `Standard`（Tier 2）或 `Quarantine`（Tier 3）专用出口；
3. Tier 1 静态住宅出口仅允许运行在关闭浏览器定位、禁非代理 UDP 的桌面指纹浏览器 / 独立受控工作区中。

---

## 5. 为什么“伪造 GPS / 自动化刷 Google 搜索”会适得其反

网上常见一些所谓“拉回送中 IP”的偏方，例如写脚本模拟目标国 GPS 坐标高频上报、或用无头浏览器自动刷 Google 搜索/点击本地商家。**`CM-Core v2` 明确禁止并反对这类做法**，原因如下：

1. **触发 reCAPTCHA 地狱与行为黑名单**：自动化抓取/异常重复请求会立即被 Google 反滥用系统识别，轻则高频弹出验证码、重则将该静态住宅 IP 打上自动化爬虫/欺诈标签，直接波及绑定在该 IP 上的正常业务与 AI 账号。
2. **伪造信号反而强化异常特征**：没有真实物理 Wi-Fi BSSID / 蜂窝基站 / 连续运动轨迹支撑的孤立假 GPS 坐标，极易被聚类算法判定为欺骗性离群值（Spoofing Outlier），不仅无法“洗白”IP，还会拖长甚至永久降低该 IP 的信誉分。
3. **破坏跨境电商与 AI 账号安全**：如果同一个住宅 IP 同时用来跑对抗性刷量脚本和登录 Amazon / PayPal / Claude，风险会从 Google 外溢到第三方反欺诈网络（共享威胁情报与 ASN/IP 评分）。
4. **违背合规与可持续运维原则**：真正有效的恢复路径只有两条——**彻底切断污染源 + 耐心冷却观察，同时走官方纠偏渠道提交客观证据**。

---

## 6. IP 卫生生命周期与官方地区纠偏标准流程（SOP）

### 6.1 生命周期状态机（`ip_hygiene.rs`）

所有被纳入管理的出口 IP 状态以原子方式（`0o600`、`O_CREAT|O_EXCL|O_NOFOLLOW` + `fsync` + `rename`，拒绝符号链接）持久化在 `<support_dir>/managed/ip-hygiene.json`：

```mermaid
stateDiagram-v2
    [*] --> Unverified: 新接入静态住宅 IP
    Unverified --> Healthy: 基线多源探测干净且无漂移
    Unverified --> GeoDrifted: 基线即检测到 .hk / CN 或国家不符
    Unverified --> Compromised: 异常 ASN / 数据中心冒充 / 明确污染

    Healthy --> GeoDrifted: 检测到 Google 或 DNS 地区漂移
    Healthy --> Compromised: 发生泄漏或严重风控异常

    GeoDrifted --> Quarantined: 人工或策略隔离（默认 14 天冷却）
    Compromised --> Quarantined: 隔离止损（至少 14 天冷却）

    Quarantined --> RecoveryPending: 冷却期满后手动释放（不可直跳 Healthy）
    RecoveryPending --> Healthy: 连续 2 次独立干净探测且零漂移
    RecoveryPending --> GeoDrifted: 任一次复测仍漂移（重置计数）
    RecoveryPending --> Quarantined: 再次严重污染
```

> **重要门禁**：在 `Quarantined` 冷却期满释放时，状态只会进入 **`RecoveryPending`**，**绝不直接跳回 `Healthy`**。必须连续通过默认 **2 次独立、零漂移的干净检测**后，才允许重新毕业为 `Healthy` 并解除 `HighRiskClean` 槽位绑定限制。

### 6.2 分步操作指南（Step-by-Step）

#### 第一步：发现疑似漂移，执行多源只读核验

通过 `checks-rs geo-drift` 对目标槽位代理运行有界、验证 TLS 证书（禁止跳过证书校验）的地区信号核验，比较以下多源信号：

- Google 响应重定向 / 区域信号（如是否跳往 `google.com.hk` / `google.cn`）；
- Cloudflare trace / IPinfo / Mullvad 等独立出口归属信号；
- 远端 DNS 解析出口国家一致性。

如果探测超时或目标不可达，工具会诚实输出 `unknown`，**绝不会静默报告 `clean`**；一旦出现 `.hk`/CN 漂移或多源显著矛盾，立即进入第二步。

#### 第二步：立即隔离止损（默认 14 天冷却）

1. 将受影响 IP 状态置为 `GeoDrifted` / `Compromised`，再转入 `Quarantined`（默认冷却期 `14` 天）；
2. 在 **`HighRiskClean` 槽位**中切换至另一个已处于 `Healthy` 状态的备用独享静态住宅 IP（`slots.rs` 与 `ip_hygiene.rs` 会自动拒绝将非 `Healthy` IP 绑定至 Tier 1 槽位）；
3. **排查污染源**：确认是否曾有开启定位的实体手机、共享 Wi-Fi、国内定位 App 或其他未隔离槽位共用过该出口 IP，并彻底切断污染源。

#### 第三步：生成官方地区纠偏档案（`GeoCorrectionDossier`）

使用 `ip_hygiene.rs` 的 `generate_correction_dossier(ip, expected_country, expected_city, observation)` 生成可复制的结构化纠偏文本（**不自动提交表单、不执行任何对抗性抓取**），包含该 IP 在多数据源的观测差异摘要，并向以下**官方渠道**逐一提交：

| 官方渠道 | 提交入口 | 备注 |
| --- | --- | --- |
| **Google IP Problem Report** | `https://support.google.com/websearch/workflow/9308722` | 官方搜索 IP 归属地纠偏表单，提供 IP、期望国家/城市与客观差异说明。 |
| **MaxMind GeoIP Correction** | `https://support.maxmind.com/hc/en-us/requests/new` | 影响大量跨境电商、支付与 SaaS 的 GeoIP2/GeoLite2 数据源。 |
| **IPinfo Correction** | `https://ipinfo.io/corrections` | 常用开发者与 AI 风控核验数据源。 |
| **IP2Location Correction** | `https://www.ip2location.com/data-correction` | 常见电商与网关地区识别补充数据源。 |
| **WHOIS Geofeed（RFC 8805）** | 联系上游 ISP / 住宅宽带供应商核实并发布 Geofeed CSV | 从权威源头修正整个 IP 段的国家/地区/城市登记；若你并非段所有者，可将纠偏档案发给 ISP 工单协助更新。 |

提交后，在账本中调用 `record_correction_submission(ip, provider, reference_note, now_ms)` 记录平台名称、工单编号与提交时间，便于复盘追踪。

#### 第四步：冷却期满 → `RecoveryPending` → 两次干净检测毕业

1. 冷却期（默认 14 天）届满期间，保持该 IP **绝对零移动定位污染**（可彻底闲置，或仅在 `Quarantine` 槽位以 `Standard`/`Paranoid` 档低频核验）；
2. 冷却期满后释放隔离，IP 状态转为 **`RecoveryPending`**；
3. 间隔执行两次独立的 `checks-rs geo-drift` 干净核验（且多源地区、DNS 国家、Google 信号均与期望国家一致、零漂移）；
4. 连续达到 **`recovery_clean_threshold = 2`** 后，账本自动将其毕业为 **`Healthy`**，重新具备绑定 `HighRiskClean` 槽位的资格；若中途任一次复测仍发生漂移，计数归零并回退至 `GeoDrifted`，继续等待或更换上游 IP 段。

---

## 7. 运维检查清单（上线前快速自查）

- [ ] **分层隔离**：Amazon / TikTok Shop / PayPal / 主力 Claude 使用独立 `HighRiskClean` 槽位，不与日常工具或手机共用出口 IP。
- [ ] **浏览器策略**：已禁用 HTML5 地理定位（`DefaultGeolocationSetting: 2`），已禁用 WebRTC 非代理 UDP（`disable_non_proxied_udp`），保留浏览器原生沙箱。
- [ ] **槽位鉴权**：多指纹浏览器场景已开启 `require_proxy_auth`，确认默认导出的 `BrowserIntegrationBundle` 未明文记录密码。
- [ ] **出口钉扎**：已为 `HighRiskClean` 槽位配置精确 IP / CIDR / ASN / 国家城市 / 禁数据中心 / DNS 与 Google 地区校验，且 `fail_closed = true`。
- [ ] **反位置污染**：Tier 1 电商槽位设为 `Paranoid`，AI 槽位设为 `Standard`；并已明确禁止开启真实定位的实体手机接入 Tier 1 出口。
- [ ] **零违规操作**：未使用 Fake-GPS 脚本、未自动刷 Google 搜索、未安装自签 MITM 根证书。
- [ ] **漂移应急预案**：确认已掌握备用 `Healthy` 静态住宅 IP，一旦触发漂移可立即将原 IP 置入 `Quarantined`（14 天冷却）并生成官方纠偏档案。
