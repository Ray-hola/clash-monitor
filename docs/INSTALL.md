# Claude Monitor 安装指南（0.7.0）

适用于 Apple Silicon Mac，构建目标为 macOS 13 或更高版本。Santa 另有自己的系统版本要求。Claude Monitor 是独立项目，与 Anthropic、Santa、Clash Verge Rev 及 MetaCubeX（Mihomo）无隶属关系。

0.7.0 将界面与产品显示名统一为 **Claude Monitor**；为兼容既有 Dock 入口、CLI 快捷方式、浏览器扩展及用户资料，磁盘上的应用包文件名（`Clash Monitor.app`、`Clash Monitor Checks.app`、`Claude Gateway.app`）、`~/Library/Application Support/ClashForClaude` 数据目录、Bundle ID（`local.clashforclaude.*`）、URL Scheme（`clashforclaude://`）及 PF 锚点（`com.apple/clashforclaude-<uid>`）在过渡期继续沿用。

## 如何选包

| 使用场景 | 下载文件 | 对应清单与签名 |
| --- | --- | --- |
| 新 Mac 首次安装，推荐完整版 | 文件名以 `-Full.zip` 结尾，含 Santa 2026.11 官方安装包 | `SHA256SUMS-Full.txt` 和 `SHA256SUMS-Full.txt.sig` |
| 已装 Santa 或兼容自动更新 | 文件名以 `-arm64.zip` 结尾，轻量版可按需下载 Santa | `SHA256SUMS.txt` 和 `SHA256SUMS.txt.sig` |

两种发布包的网关、保护助手与代理能力相同：均包含原生 Rust 常驻网关（`cfc-gateway`）、检测后端（`cfc-checks`）、统一最小化保护助手（`cm-helper`）、原生 CLI 入口（`cfc-cli`）及随附的固定版本 arm64 Mihomo（`Contents/Helpers/mihomo`，GPLv3）。同一 Release 下另附 `mihomo-<tag>-<shortsha>-corresponding-source.tar.gz` 与独立校验文件 `SHA256SUMS-Mihomo-Source.txt` / `SHA256SUMS-Mihomo-Source.txt.sig`。完整版可以在代理尚未配置好时离线安装 Santa；联网前仍须通过防火墙和代理必检。

## 安装前（零 Python / Ruby / 开发工具依赖）

- **签名与完整性**：程序使用本机临时签名（ad hoc），未使用 Developer ID，未通过 Apple 公证。macOS 可能阻止打开。请保留系统安全设置，遇到拦截时可审阅同一标签的源码并按 README 在本机构建。SHA-256 与发布签名用于验证压缩包完整性及对应发布来源，不能替代 Apple 公证。
- **零运行时外部解释器**：0.7.0 发布包在安装、首次向导、启动保护、代理管理、可信自动组核验、更新与回滚全流程均**不再需要** `/usr/bin/python3`、`/usr/bin/ruby` 或 Xcode Command Line Tools（`xcode-select`）。运行时仅需本机 macOS 管理员授权（按网关会话验证，不安装常驻 `LaunchDaemon`）。
- **选择一种代理模式（严格互斥）**：
  - **外部 Clash Verge Rev · TUN（0.7.0 默认 / 保留）**：继续沿用时请先安装并配置 Clash Verge Rev——启用 TUN 和自动路由，准备唯一的本机 mixed 监听入口 `127.0.0.1:7893`，固定指向已有的纯代理组。所有分支均须为代理路径，包含 `DIRECT`、`GLOBAL`、循环或未知路径会阻断。仅有同端口的普通 HTTP 代理无法通过检查。
  - **内置 Mihomo · 应用专用（0.7.0 实验性 / 可选启用）**：未安装 Clash Verge Rev 或仅希望保护受管应用时，可在向导或控制台「代理」页显式开启并确认边界提示。支持离线导入本地 YAML 文件、`vless://` / `trojan://` 节点链接，或一次性显式读取本机已有 Verge 配置（0.7.0 **不支持** `http(s)://` 远程订阅链接与定时自动拉取）。
- **目标应用**：另行安装要保护的 Claude Desktop、Claude Code 原生程序或 Google Chrome。发布包不含这些应用、代理订阅、节点凭据或 Chromium。

## 0.7.0、0.8.0 与明确不做边界

- **0.7.0 交付范围**：零 Python / Ruby 运行时常驻核心（`cfc-gateway`、`cm-helper`、`cfc-checks`、`cfc-cli`）、原生「代理」页、保留外部 TUN 默认路线、实验性内置 Mihomo（仅离线本地 YAML / `vless://` / `trojan://` / 显式 Verge 迁移）、Config Digest V2 可信自动组与 0.6.2 手动升级兼容。
- **推迟至 0.8.0**：远程 `http(s)://` 订阅 URL 导入（0.7.0 统一拒绝并返回 `E_SUBSCRIPTION_UNSUPPORTED_IN_0_7`）、定时自动刷新与订阅差异审核（diff）界面、更多代理协议、节点可用率/延迟历史折线图、检测页 `ChecksWeb` 原生化，以及物理 `.app` 文件名、数据目录与仓库改名迁移。
- **明确不做（Non-Goals）**：运行时下载或切换任意 Mihomo 内核版本、完整 Clash 规则编辑器、宿主机系统代理接管或内置模式开启系统 TUN 自动路由、复杂地理分流规则、第三方脚本执行（`script` / 外部 `provider` / `external-ui`）、虚拟机隔离，或要求申请付费 Apple 开发者账号。

## 两种代理模式边界对比：外部 TUN（默认）vs 内置 Mihomo（实验性）

0.7.0 绝不会因为检测到某目录或文件而隐式切换到内置模式；已有 0.6.2 外部 TUN 用户升级后保持外部模式与五项 VPN 必检不变。内置模式在通过 M-1 实机抓包晋级门禁（Gate 2）前保持“实验性 / 可选启用”。**无论选择哪种模式，均不承诺全协议、任意进程零泄漏。**

| 能力维度 | 外部 Clash Verge Rev · TUN（0.7.0 默认 / 保留） | 内置 Mihomo · 应用专用（0.7.0 实验性 / 可选启用） |
| --- | --- | --- |
| 默认与升级行为 | 新装与 0.6.2 升级默认路线；老用户绝不自动迁移 | 仅在向导或「代理」页手动 opt-in 并确认说明后启用 |
| 受管应用直连 IPv4/IPv6 TCP & UDP（含直连 UDP/53、QUIC、STUN 及绕过直连 `7893`/`17893`） | **内核强约束**：PF 仅放行 `127.0.0.1:<app_port>`，其余阻断 | **内核强约束**：相同 PF 专用组规则，加 `17893` 会话凭据与 `user` 围栏 |
| 经网关 `CONNECT` 的业务 HTTP/HTTPS/WS（代理端解析） | **内核强约束 + 宿主机 TUN 路由**：应用走网关，五项 VPN 必检核验 | **内核强约束 + 仅应用层约定**：应用走网关，Layer 2 鉴权转发至 `17893` |
| `mDNSResponder` 系统代发 DNS — 受保护 Chrome（`--host-resolver-rules`） | **宿主机 TUN 路由\***：默认走 `utunN`，受局域网 DHCP 排除路由 / IPv6 影响 | **仅应用层约定**：依赖浏览器解析参数阻止本地系统解析 |
| `mDNSResponder` 系统代发 DNS — Claude Desktop 与 Claude Code CLI | **宿主机 TUN 路由\***：默认走 `utunN`，受局域网 DNS、IPv6 及 Verge 规则模式影响 | **已知未覆盖边界**：PF 不拦截 `AF_UNIX`/Mach IPC 委托给系统 `mDNSResponder` 的查询 |
| `trustd` OCSP/CRL 证书吊销与 `codesign` 校验 | **宿主机 TUN 路由\***：若 Verge 宿主机处于 `Rule` 模式，Apple/OCSP 可能按规则 `DIRECT` 出 `en0` | **已知未覆盖边界**：PF 无法拦截系统守护进程 `trustd` 发出的网络请求 |
| IPv4/IPv6 ICMP 与非 TCP/UDP 协议 | 路由 IPv4 为 **宿主机 TUN 路由**；回环及未路由 IPv6 仍属 **已知未覆盖边界** | **已知未覆盖边界**（无 Developer ID `NEFilterDataProvider` 无法按应用拦截 ICMP） |
| 代理节点自身域名引导解析 | 由外部 Clash Verge 独立管理 | **显式引导依赖**：纯 IP 节点默认零直连 DNS（`ip_only`）；域名节点须显式选择 IP 字面量 DoH/DoT（`explicit_doh`），不可达即 fail-closed，绝不回退 `/etc/resolv.conf` |
| 对宿主机其他应用、默认路由与系统代理的影响 | 宿主机级 TUN 接管全局流量 | **内核强约束无干扰**：内置内核关闭 TUN、自动路由与系统代理写入 |

## 从 0.6.2 手动升级与可信自动组迁移

**从 0.6.2 升级到 0.7.0 需要手动切换一次网关。** 本次将常驻网关（`cfc-gateway`）、监听转发与保护助手（`cm-helper`）从 Python/Ruby 迁移为原生 Rust，控制通道升级为 `console-v2.sock`，并更新了常驻组件指纹。运行中的 0.6.2 自动更新器会校验签名与压缩包后准确停在手动升级提示，保持现有受保护会话不断，不会覆盖正在运行的旧核心。

1. 从 [GitHub Releases](https://github.com/Ray-hola/clash-monitor/releases) 下载 `0.7.0` 的 ZIP、清单与 `.sig` 签名并完成离线验签。
2. 保存工作并备份 `~/Applications/` 中的旧版应用（也可预先备份 `~/Library/Application Support/ClashForClaude`）。
3. 选择方便中断连接的时间，在菜单栏点击 **「停止网关并断网」**，等待旧网关退出并释放 `guard.lock`。
4. 将解压后的三个应用（`Clash Monitor.app`、`Clash Monitor Checks.app`、`Claude Gateway.app`）一起整体替换到 `~/Applications/`。
5. 打开 **Clash Monitor.app**，按系统弹窗完成管理员授权，确认网关、防火墙、代理模式与必检全部恢复通过。

**可信自动切换组（Config Digest V2）迁移说明**：0.7.0 不再需要 Ruby 或运行 `failover.py`。外部模式老用户原有的 `fallback-v1.sha256` 会由内置纯 Rust 只读兼容校验器核对；只要当前配置精确匹配旧摘要且通过 V2 安全校验，便会自动单向升级为 `fallback-v2.sha256`（V2 文件一旦生成即不再回退 V1；若文件损坏则保持阻断等待重新确认）。新设备或变更组成员/顺序后，请直接在控制台 **「代理 → 可信自动切换组」** 核对 2 至 8 个配置内节点及顺序并点击 **「确认并信任当前自动组…」**。内置模式使用独立登记文件 `managed-fallback-v2.sha256`，与外部模式严格隔离。

## 安装与首次启动

1. 从 [GitHub Releases](https://github.com/Ray-hola/clash-monitor/releases) 下载同一版本的 ZIP、对应清单和签名，放在同一空目录中，按文末命令核对签名与摘要。
2. 解压，把文件夹中的三个应用一起复制到**当前用户**的 `~/Applications/`（在 Finder 按 `⇧⌘G` 输入该路径）。保留应用名称，辅助入口会按此路径定位主程序。
3. 打开 **Clash Monitor.app**。首次打开时跟随「设置向导」选择代理模式（外部 TUN 或实验性内置 Mihomo）、核验原生组件与系统保护。管理员验证仅在 macOS 系统窗口进行。等待必检通过后，从控制台打开目标应用；已在外部启动的进程不能就地接管。
4. **Claude Gateway.app** 是受保护的桌面启动入口，**Clash Monitor Checks.app** 打开诊断页。Claude Code 可从概览的「在终端启动」使用，标准安装会在安全且无冲突时自动创建 `~/.local/bin/claude-guard`（符号链接至包内零 Python POSIX `/bin/sh` 包装脚本 `Contents/Resources/Claude Code.command`，并 `exec` 转交 `../MacOS/cfc-cli`，无需修改终端配置，已有文件或自定义链接会保留）。

## 设置向导与「代理」页

在左侧栏底部可以随时打开「设置向导」，已通过的项目默认折叠，切回窗口会自动复查。已有网关记录的用户升级后保留原有启动偏好。

- **系统与代理**：检查三个应用的配套版本、包内原生组件（`cfc-gateway`、`cfc-checks`、`cm-helper`、`CMStatus.dylib`）、所选代理模式（外部 Verge 控制器 + TUN + 专用路径，或内置 Mihomo 离线配置与引导 DNS 策略）。不再检查或触发安装 Xcode Command Line Tools、Python 或 Ruby。
- **启动保护**：需要完整保护时，按下方步骤安装并授权 Santa。服务就绪后点击「接入并启用保护」即可一起申请接入和防火墙自检。
- **仅使用基础网关**：未接入 Santa 且没有受管桌面版的新用户可先选择这项；已接入的保护不会因此降级。
- **「代理」页（0.7.0 新增）**：集中展示当前模式与边界提示、当前路径与 4 项实时租约剩余时间、阻断原因与恢复前置条件；支持外部/内置入口下的脱敏节点列表、单节点延迟探测（仅用于参考，不延长放行租约）、手动选点、可信自动切换组确认，以及内置模式下的离线配置导入（本地 YAML / `vless://` / `trojan://` 预览确认）与配置回滚。外部共享组下保持只读，不主动改写 `GLOBAL` 或规则。

## 是否需要 Santa

| 需求 | Santa |
| --- | --- |
| 从专用入口启动本机已有应用，使用网关、断网保护和网络诊断 | 新用户可以先不接入 |
| 拦截匹配签名的 Claude 外部直启，包括新下载、改名和替换副本 | 需要 |
| 启动已受管的 Claude Desktop、更新后复核、桌面版下载和回滚 | 需要 |
| 在控制台自动或手动查询 Claude Desktop 和 Claude Monitor 更新 | 当前版本需要 |

**已经接入 Santa 的用户请保留安装和授权。** 关闭扩展会影响外部副本拦截和受管启动。若仅使用基础网关，从其他位置直接打开的程序可能自行联网。专用组防火墙限制 TCP 和 UDP，未完整覆盖其他协议、系统代发、解释器脚本或改签程序。

### 接入步骤

1. 在完整版的「设置向导」点「安装随附的 Santa」。程序会通过原生校验核对 [Santa 2026.11 官方包](https://github.com/northpolesec/santa/releases/tag/2026.11) 的大小、SHA-256、开发者身份与 macOS 安全评估，通过后打开系统安装器。已装 Santa 时直接复查服务和权限。轻量版可通过受保护网关获取同一安装包。
2. 在「系统设置 → 通用 → 登录项与扩展 → 端点安全扩展」启用 Santa，再到「隐私与安全性 → 完全磁盘访问权限」允许 **Santa Endpoint Security Extension**。无需为本项目额外启用 Santa 网络过滤。权限说明见 [Santa 官方文档](https://northpole.dev/deployment/profile-tcc/)。
3. 保持本机 Monitor 模式。在 Claude Monitor 的「启动保护」点「接入 Santa」，确认规则核验通过。已有集中管理或冲突策略时请联系管理员，不要清空策略。

Santa 可观察整台 Mac 的进程启动，本地日志可能包含其他应用的路径和参数。匹配的启动规则对全机生效，其他账户直接打开同签名的 Claude 也可能被拒绝。仅在接受这个范围时接入。Claude Monitor 不配置云端同步。

## 日常升级、验签与卸载

- **常驻网关会话**：按 `⌘Q` 或关闭控制台窗口会保留后台 Rust 网关（`cfc-gateway`）与受保护会话；要彻底停止服务，请在菜单栏选择 **「停止网关并断网」**。手动更换整个程序或卸载前，请先保存工作并停止网关。
- **兼容性更新与重启**：0.7.0 原生更新器默认仅对纯界面或静态资源变化尝试热切换；涉及常驻网关（`cfc-gateway`）、检测后端（`cfc-checks`）、保护助手（`cm-helper`）、CLI 入口（`cfc-cli`）、随附 Mihomo、`CMStatus.dylib` 或信任根变更时，会提示择时手动升级，期间原有保护持续生效。
- **手动核验发布签名**：使用此前已信任的 `release_signers` 核对摘要清单与发布签名（轻量版请将两行中的 `SHA256SUMS-Full` 改为 `SHA256SUMS`；核验 GPLv3 对应源码归档请使用 `SHA256SUMS-Mihomo-Source`）：

```sh
ssh-keygen -Y verify -f release_signers -I clash-monitor -n clash-monitor-release -s SHA256SUMS-Full.txt.sig < SHA256SUMS-Full.txt
shasum -a 256 -c SHA256SUMS-Full.txt
```

- **卸载**：已启用 Santa 时，单独删除应用不会移除 Santa 规则或此前用开发脚本接入的缓存；请先停止受保护应用与网关，若曾手动执行 `scripts/claude-cache.py` 接入过 Desktop 缓存，需在**源码仓库目录**通过 Python 3 按 [仓库 README](https://github.com/Ray-hola/clash-monitor#卸载) 的步骤恢复缓存（普通零 Python 发布包用户若未使用过该脚本可跳过此步）并仅清理带 `Clash Monitor Claude v1` 注释的规则，再执行 `sudo /sbin/pfctl -a "com.apple/clashforclaude-$(id -u)" -F rules` 仅清除本应用锚点，最后删除 `~/Applications/` 中的应用。不要清空 Santa 全部规则或整个系统防火墙。
