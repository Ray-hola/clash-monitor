# Claude Monitor（Clash Monitor 0.7.0）

<img src="docs/monitor.png" alt="举着流量监测仪的像素小螃蟹" width="100">

macOS 本地网关，统一保护由 Claude Monitor 启动的 Claude Desktop、Claude Code CLI 与 Clash Chrome。

当前最新已发布版本仍为 **v0.6.2**：[新 Mac 下载完整版（Apple Silicon）](https://github.com/Ray-hola/clash-monitor/releases/download/v0.6.2/Clash-Monitor-0.6.2-macOS-arm64-Full.zip) · [已装 Santa 下载轻量版](https://github.com/Ray-hola/clash-monitor/releases/download/v0.6.2/Clash-Monitor-0.6.2-macOS-arm64.zip) · [校验与签名](https://github.com/Ray-hola/clash-monitor/releases/tag/v0.6.2) · [0.7.0 安装与权限说明](docs/INSTALL.md) · [0.7 迁移方案](docs/CLAUDE-MONITOR-0.7-MIGRATION.md) · [M-1 架构裁决](docs/M-1-ARCHITECTURE-DECISIONS.md) · [0.7.0 发布前门禁清单](docs/RELEASE-0.7.0-CHECKLIST.md)

完整版随附 [Santa 2026.11 官方安装包](https://github.com/northpolesec/santa/releases/tag/2026.11)。打开「设置向导」点「安装随附的 Santa」，无需再下载，安装与扩展授权由你在系统窗口确认。已装 Santa 的 Mac 和自动更新可用轻量版。

0.7.0 采用 **SwiftUI/AppKit 控制台（`ClashForClaude`）+ Rust/Tokio 常驻网关（`cfc-gateway`）+ Rust 检测后端（`cfc-checks`）+ 统一最小化 root 保护助手（`cm-helper`，静态链接 `Sources/status.c` 原生 `cm_owns_listener`、零 `lsof` fork、零 YAML 解析器）+ 原生 CLI 入口（`cfc-cli`）**。正式发布包运行**零 Python / Ruby / Xcode Command Line Tools 依赖**；程序使用本机临时签名，未通过 Apple 公证，拦截匹配签名的外部直启、受管桌面版与内置更新检查依赖 Santa。

```
受保护应用 (gid = 60000+uid) ──▶ Listener 1A (127.0.0.1:<app_port>, PF 锁组)
                                    ├─ 外部模式 (0.7.0 默认): 127.0.0.1:7893  → Clash Verge Rev · TUN
                                    └─ 内置模式 (0.7.0 实验性): 127.0.0.1:17893 → 内置 Mihomo (nobody + 256-bit 会话鉴权)
控制台 / 扩展 / 内部探针 ──▶ console-v2.sock / proxy-panel.sock / Listener 1B ──▶ cfc-gateway ──▶ 一次性 helper.sock ──▶ cm-helper (root)
```

0.7.0 默认保留 **外部 Clash Verge Rev · TUN**（`127.0.0.1:7893` + 五项 VPN 必检），0.6.2 老用户升级后永不自动切换；新用户或按需测试可在「设置向导」或「代理」页显式启用 **实验性内置 Mihomo · 应用专用**（`127.0.0.1:17893`，支持离线 YAML / `vless://` / `trojan://` 导入与两档显式引导 DNS，不支持远程订阅 URL，且在通过 [M-1 实机抓包 Gate 2](docs/RELEASE-0.7.0-CHECKLIST.md) 前不替代外部 TUN 成为默认）。无论内置或外部模式均**不承诺全协议、任意进程零泄漏**，内置模式无系统 TUN，受管应用通过 `mDNSResponder`/`trustd` 发出的系统级请求及 ICMP 为已知未覆盖边界。

此项目不包含代理订阅、节点凭据或 Chromium；0.7.0 Release 成品包将随附固定版本 arm64 Mihomo（`Contents/Helpers/mihomo`，GPLv3）并在同一 Release 下同步提供 GPLv3 §6(d) 对应源码归档。为兼容既有用户资料与 Dock/CLI 入口，0.7.0 先统一用户可见显示名为 **Claude Monitor**，沿用 `Clash Monitor.app` 等磁盘包名、`~/Library/Application Support/ClashForClaude` 数据目录、`local.clashforclaude.*` Bundle ID、`clashforclaude://` 与 PF 锚点 `com.apple/clashforclaude-<uid>`。

### 0.7.0、0.8.0 与明确不做（Non-Goals）边界

- **0.7.0（当前迁移版本）**：零 Python / Ruby 运行时常驻网关（`cfc-gateway`）、检测后端（`cfc-checks`）、统一保护助手（`cm-helper`）与 CLI（`cfc-cli`）；保留外部 Clash Verge Rev · TUN 默认路线与五项 VPN 必检；提供实验性 opt-in 内置 Mihomo（仅支持离线 YAML、`vless://`、`trojan://` 与显式本机 Verge 配置迁移）、Config Digest V2 可信自动切换、单节点延迟探测与配置回滚。
- **0.8.0（后续版本范围）**：远程 `http(s)://` 订阅 URL 导入（0.7.0 在预览阶段统一拒绝并返回 `E_SUBSCRIPTION_UNSUPPORTED_IN_0_7`）、订阅定时刷新与差异审核（diff）界面、扩展更多代理协议、节点可用率/延迟历史折线图、检测页 `ChecksWeb` 原生化，以及物理 `.app` 文件名、数据目录与仓库改名迁移。
- **明确不做（Non-Goals）**：运行时下载或切换任意 Mihomo 内核版本、完整 Clash 规则编辑器、宿主机系统代理接管或内置模式开启系统 TUN 自动路由、复杂地理分流规则、第三方脚本执行（`script` / 外部 `provider` / `external-ui`）、虚拟机隔离，或要求申请付费 Apple 开发者账号。

提供实验性的 Clash Chromium 打包脚本，详情见下文。

## 专用入口与可信自动切换（0.7.0 / 0.6.2 兼容）

外部 TUN 模式下，Claude Monitor（Clash Monitor）使用 `127.0.0.1:7893` 的单独 mixed 入口；它从实际监听配置识别代理组，组名、节点名、服务器地址和应用网关端口均无需写入代码。Clash Verge 中的 GLOBAL 和该入口的选择可以不同。若专用组手选了固定节点，Mihomo 不会替该选择使用同组内未选中的 fallback。

**在 0.7.0 接入或迁移可信自动切换组（Config Digest V2，零 Python / Ruby）**

1. 在外部 Clash Verge 里，给专用入口指向的选择组选中一个 fallback 组（内置模式则在「代理」页选择/导入配置）。确认它只包含你信任的 2 至 8 个配置内节点，没有直连、额外跳转或外部提供器，核对节点及顺序；应用不会默认信任新订阅。
2. 在控制台打开 **「代理 → 可信自动切换组」** 核对节点与顺序并点击 **「确认并信任当前自动组…」**（由 `cfc-gateway` 写入 `fallback-v2.sha256`；内置模式使用独立登记文件 `managed-fallback-v2.sha256`）。仅保存组和节点配置的摘要，不保存凭据；0.7.0 `.app` 包不再包含 `failover.py`，0.6.2 老用户原有的 `fallback-v1.sha256` 会在升级后首次验证时由内置 Rust 兼容校验器自动单向升级为 V2。
3. 「代理」页及工具栏浮层显示节点序号（按 fallback 组顺序）、最近单节点测速和故障信息。测速只用于诊断。网关在建立新连接之前、HTTPS 检测前后和运行中复核实际路径。路径改变或隔离、VPN 必检失败时立即撤销旧结果并关闭受保护连接。恢复需要新路径出口必检和连续两次 HTTPS 检查通过。

**专用入口回到固定节点时**，网关先阻断并复核原有的可信记录。当前源码和本机修复版区分两种情况，GitHub 已发布的 0.6.2 尚未包含这项修复。

- 若 `GLOBAL → 自动切换`，且 `7893 → Proxy` 中的 `Proxy` 仍为独立选择器，允许将它恢复为 `Proxy → 自动切换`。写入目标仅为专用选择器，不修改 `GLOBAL`、共享自动组或订阅。示例中的组名由实际配置确定。
- 若 `GLOBAL → Proxy`，或有其他组、跳转代理引用专用选择器，保持只读。多监听、规则模式、手动断网、可信记录不匹配或隔离检查失败时也不会自动写入。

自动复核至少间隔 30 秒。恢复操作会回读选择器和全局选择，重新验证出口与 HTTPS 后才放行。限流或测速波动本身不会触发主动换线。

已经登记的自动组若更换了成员、服务器或认证参数，网关会保持阻断。确认变更后，选择方便中断的时间从菜单栏停止网关（若使用外部模式并需手动重选，可在停止网关后备份或移除 `~/Library/Application Support/ClashForClaude/fallback-v2.sha256` 及历史 `fallback-v1.sha256`），再在控制台「代理」页重新确认并信任新自动组。正常的同组节点切换无需重新登记。

## 使用

0.5.35 起，首次打开主程序会进入「设置向导」。它会检查运行环境、配套应用、实际代理路径、Santa 和系统保护，自动补齐缺失的 `claude-guard` 快捷入口。已通过的项目会收起，切回窗口时自动复查。已经使用网关的用户升级后保留原启动设置，可从侧栏底部打开向导。详见[首次设置和授权范围](docs/INSTALL.md#设置向导)。

打开 `~/Applications/Clash Monitor.app`，默认自动开始自检。若 macOS 请求管理员授权，在系统弹窗中完成验证。等待实际 TUN、代理和 VPN 五项必检全部通过。首次接管通过普通入口打开、尚未受保护的应用时，保存工作并退出该应用，再从「保护并启动」进入。已受保护的 Claude / Clash Chrome 不需要为恢复联网而退出。普通 Chrome 使用其他资料目录，不受这些进程规则影响。

只有从保护入口启动并继承专用身份的进程受保护。已运行的普通窗口无法补加身份，控制台会拒绝复用它们。已有受保护的桌面应用可以重新识别并继续使用。

## 常驻网关和兼容升级（0.6.0 起）

从 0.5.x 迁移需要择时退出旧网关并打开新版一次，受保护连接可能中断，macOS 可能要求验证。0.6.0 将网关、监测和防火墙核验留在后台。退出控制台或按 ⌘Q 后继续保护，重新打开会核对进程身份并连接原网关。要彻底退出，在菜单栏选择「停止网关并断网」。不注册开机登录项。

「软件更新」显示控制台、常驻保护和转发组件各自的版本及网关进程号。启用自动检查时，默认允许自动下载和切换兼容版本，可单独关闭。只有控制台在线、专用网关与 Santa 核验通过时才尝试切换。全程通过现有网关下载，校验独立发布签名、包摘要、版本、三个应用和常驻组件。新窗口确认连接前，原控制台继续工作。已建立的连接保留原转发函数，新连接使用新版本。所有连接共用原有安全检查和阻断机制。

- 更新不替换正在运行的常驻保护组件。防火墙、网关核心、原生必检程序、更新信任根等有实质变化时会提示择时手动升级。已关闭的保护不会通过升级自动恢复。
- 交接期间出错时尝试恢复原应用。成功后优先保留一个已验证可回滚的版本。正在使用或无法验证的备份会保留。若系统在文件替换中突然断电，可能留下未完成的 `.handoff-*` 目录，此时停止自动更新并保留现场。
- 控制台自身启动失败或关闭不代表网络停止。控制台与后台失联时，请先重新打开控制台确认。后台网关本身结束后原有防火墙限制仍保留。
- 通过「设置向导」安装 Santa，或在「软件更新」中检查 Santa。安装请求需用户主动发起，有受保护会话时暂缓升级。应用只提供核验过的官方版本。权限、全机影响和更新验证见[安装指南](docs/INSTALL.md)。

## 控制台与自动检查更新（0.5.31 起）

0.5.34 的应用图标是手持流量监测仪的橙色像素小螃蟹。概览、启动保护、软件更新与两个网络诊断页使用统一的边距和标题层级，通过留白分区。菜单栏仍用状态图标区分正常、告警和阻断。

概览显示最近 60 秒的网关上传和下载速率。曲线取自本次运行的实际累计字节数，采样中断后重新开始，不写入磁盘。右上角「代理」可查看路径或重新检测，侧栏可切换到启动保护、软件更新、Claude 检测和网络连通。

「软件更新」默认在每次启动且网关、防火墙、Santa 均就绪后分别检查 Claude Desktop 与 Clash Monitor，此后每 24 小时检查一次。可以改为每 6 小时、每周或关闭，偏好保存到本机。关闭自动检查后仍可点「立即检查」。控制台窗口关闭、菜单栏进程仍运行时，检查继续。停止后台网关后不再检查。

- 两项检查均通过现有专用网关发送固定地址的 HTTPS 请求。断网或保护未通过时等待恢复。每项独立计时，失败后间隔 15 分钟、1 小时重试，连续失败后回到正常周期。网络切换会使在途结果失效。
- Claude Desktop 复用官方版本接口。只有点击「下载并验证」才会获取程序包。Clash Monitor 查询 [GitHub Releases](https://github.com/Ray-hola/clash-monitor/releases) 的最新正式版，不读取分支和普通标签，兼容更新由独立开关控制。未发布、检查失败和已是最新分别显示。点击「查看发布页」会交给默认浏览器打开。
- 侧栏角标和菜单栏中的「软件更新」显示可用更新数。页面中的检查时间仅记录本次启动以来的结果。

## Claude Desktop 安全更新（0.5.29 起）

从侧栏「软件更新」或「概览 → 受保护应用 → Claude Desktop」进入。网关、防火墙、VPN 和 Santa 启动保护通过后，控制台经专用网关查询官方 macOS 通用版。确认版本后点「下载并验证」。下载中断可重试一次，续传要求服务器返回相同的强 ETag 和准确的字节范围。取消、保护失效或验证失败都不会关闭现有窗口。

控制台核对安装包路径、架构、版本、Anthropic 团队、应用标识、嵌套签名和 macOS 安全评估结果。完全退出 Claude 后，从 Clash Monitor 或 Claude Gateway 重新启动，程序在专用身份下复验并切换受保护副本。独立 Claude Code CLI 不参与桌面版轮换。

从 0.5.30 起，已接入 Santa 且具有受管安装包的系统可以独立启动和检查更新，无需在系统或个人应用程序目录保留 Claude.app。受管包与 SHA-256 记录在用户的 `Library/Application Support/ClashForClaude/DesktopUpdates` 下。当前安装包在 `current`，唯一回滚包在 `previous`，运行副本仍在 Santa 专用目录中。丢失 Santa 时拒绝受管启动。

- 新版先放到 `pending`，不覆盖当前包。启动助手确认执行成功后，网关再等 5 秒复核进程身份、网关、防火墙、Santa 和版本。复核通过后将上一版轮换为回滚包。进程提前退出或保护状态变化时，保留原有恢复材料。
- 在「安全更新 → 回滚…」确认后，会再次验证上一版签名并准备下次切换。操作会替换待安装版本，保留运行中的窗口。回滚只切换程序版本，不恢复或清除用户数据。
- `install.sh` 验证 Clash Monitor、完整检测和 Claude Gateway 三个组件后，在 `backups` 中保留一套可回滚的安装备份。连续安装但尚未重启时，优先保留当前进程实际使用的版本。无法核实运行文件时跳过清理。非标准目录、签名或组件异常的备份、仍在使用的路径和 Dock 配置不会被自动删除。

## 启动自检和持续监控（0.5.25 起）

打开应用时默认发起一次系统保护自检，可在「启动保护」关闭下次自动自检。不会安装登录项、自动打开 Claude、自动添加 Santa 规则或代替 macOS 授权。授权被取消或自检未通过时网关不放行，可在「概览」手动重试。关闭窗口后菜单栏进程继续监控，选择「停止网关并断网」后停止。此版本起手动断网会保存在用户目录中，重开后仍需主动恢复。

「概览 → 持续监控」不依赖检测页是否打开，也不会清空完整检测记录。

- 0.5.27 起，订阅刷新改写文件时间或替换文件时，网关按完整配置字节和内核当前代理链判断是否需要断开。两者相同且必检仍有效时，保留连接和原有验证到期时间。检查中途发生同内容替换时，网关在原时限内再核对一次实时路径。配置内容变动（包括仅修改注释）、实际代理路径变化或无法稳定核实时，立即阻断并重新验证。该机制无法阻止上游代理或远端服务自行断开。
- 公网出口复用 VPN 必检。成功后间隔 8 秒再次检查，记录同一来源的出口地址变化时间。地址变化可能来自代理切换。明确不安全的出口、TUN 或代理路径失效仍按原规则立即阻断，监控结果不能打开网关或延长必检有效期。
- 网关放行后立即经已保存的专用网关端口向 Fastly、Surfshark 和 BrowserLeaks 发起 4 项 HTTPS 采样。随机测试域名不含会话标识、文件名或业务内容。检测服务可看到代理出口及测试域名所用解析器。成功后间隔 5 分钟复查。0.5.26 起，部分或全部无样本、归属未知或异常时均在 30 秒后复查一次，之后恢复常规间隔。手动「复查 DNS」同样遵守最短 30 秒间隔。阻断或路径变化会作废旧结果。日志记录缺失项目、固定错误类别和耗时，不输出解析器 IP、随机域名或响应正文。
- 分母 4 表示 Fastly、Surfshark、BrowserLeaks IPv4 和 BrowserLeaks IPv6 四项。每项当轮取得真实解析器地址才计一次，相同地址跨项去重。Fastly 返回 HTTP 200 但解析器字段为 `not found` 时不计成功，也不会用客户端 IP 替代。自动采样和手动检测均按 [BrowserLeaks 检测页](https://browserleaks.com/dns)的 12 位随机标签格式生成测试名，DNS 采样单独使用 6 秒连接、8 秒单请求上限。代理健康检测与 VPN 必检的时间限制不变。
- 与已有检测页一致，CN 解析器或非公网解析器地址触发复核提示。单次第三方服务失联或解析器归属无法独立证明泄漏，不因此关闭正常连接。该采样仅反映探测请求经过代理时观察到的解析器，不测宿主机直连基线，也不覆盖系统服务代发的全部 DNS。
- 约每 5 秒只读抽查专用组进程的已建立 TCP 和有远端地址的 UDP 套接字，按进程启动时间与身份复核。仅统计网关及其他对端数量，短连接、无连接 UDP 和其他身份的网络操作可能未被观察。其他对端也可能来自入站连接。未完整读取时显示采样不完整，发现可疑对端会提示复核。实际拦截仍依赖防火墙、启动保护和网关。

## Santa 启动保护（0.5.24 起）

「概览」显示网关、受保护应用和检查结果。工具栏「代理」可查看端口、接口、进程数及断网状态。关掉最后一个 Claude 窗口后，再点「切换到应用」或打开 Claude Gateway，会向受保护的原进程发送 macOS 重新打开窗口事件。手动断网状态保持不变。

1. 新电脑建议下载文件名含 `Full` 的完整版。在「设置向导」或「启动保护」点「安装随附的 Santa」，在系统安装器确认。轻量版可通过受保护网关下载。检测到已有安装时直接检查服务和权限。首次接入时，在系统设置的「通用 → 登录项与扩展」中启用 Santa 端点安全扩展，在「隐私与安全性 → 完全磁盘访问权限」允许 **Santa Endpoint Security Extension**。
2. 在控制台「启动保护」点「接入 Santa」。已有受管理的 Santa 或冲突规则时，本工具会停止接入。仅支持本机 Monitor 模式，不配置云同步。Santa 会在全机观察程序启动，本地日志可能含其他程序的路径和参数。规则为系统范围，其他用户直接运行同一 Claude 签名也会被拒绝。
3. 等到签名规则、防火墙、TUN 和 VPN 均通过。从「概览」、Claude Gateway 或下方的受保护命令启动。外部副本不会自动转到网关，匹配的直启会被拒绝。重新命名、拷贝、原子替换不会改变原有签名身份。
4. 如需访问桌面项目，在「隐私与安全性 → 文件与文件夹」检查小写 **claude** 下的「桌面文件夹」。这个授权独立于 Santa。无须给 Claude 完全磁盘访问权限。[Apple 文件夹权限说明](https://support.apple.com/zh-cn/guide/mac-help/mchld5a35146/mac)

[Santa 的签名规则](https://github.com/northpolesec/santa/blob/2026.10/docs/docs/features/binary-authorization.mdx)只处理指定开发团队与 14 个程序标识的组合。规则和目录所有权在接入后周期复核。核验失败时，新受管 Claude 启动会被拒绝，已运行进程继续受 PF 限制。关闭扩展或出现更高优先级的放行规则可能让外部启动失去拦截。新标识、移除或更换签名、解释器脚本不保证匹配。

### 更新后自动复核

接入 Santa 并启用系统保护后，控制台的「启动保护」页会显示自动复核状态。原「复核并修复」按钮保留为手动入口。正常升级不需要点这个按钮。复核随授权的网关会话退出，未加入开机守护服务。重新开启系统保护仍可能需要 macOS 管理员授权，macOS 的隐私授权也由系统独立决定。

- 桌面端在专用身份下克隆并验证官方程序包，首次启动将 Desktop 的 `claude-code` 缓存原子接入专用组，保留原路径链接。自动复核覆盖当前选用的应用程序目录中的 Claude Desktop、受保护的运行副本、已接入的内置 CLI 缓存和归墟的原生 CLI。不会递归巡查下载目录、聊天或工作项目。任意自定义路径仍需从保护入口启动并核验，可能受到 macOS 文件权限限制。
- 独立工作线程每秒比较文件标识及元数据，文件连续稳定后才进行签名验证。先核对当前用户、PF 监测状态及 Santa 规则，再检查官方团队和程序标识。未发生变化的 CLI 不反复克隆或计算哈希。完整桌面程序的资源与嵌套签名会在启动时再次核验。已打开的窗口不会因后台复核被关闭。桌面程序在下一次受保护启动时重新克隆。
- 已确认的 CLI 在管理员私有临时目录完成签名核验，以 SHA-256 为目录名原子发布。程序归 root 所有，模式 0754，普通身份可以读取签名，执行权限仅限专用组和管理员。切换内置 CLI 链接时已降权到登录用户与专用组，保留原件。同一路径重复更新时另存前一份原件。如果整份已发布目录丢失，只有与原摘要一致的内置 CLI 备份可用于恢复。
- 代理、TUN、VPN 或进程身份异常仍按原规则阻断。下载不完整、签名异常和复核冲突单独记录在 `gateway.log`，按 2、5、15、60、300 秒退避，之后最多每 300 秒重试一次。文件发生变化则重新计时。默认受管的本机 CLI 最多等待 10 秒获取新副本，超时拒绝本次启动，终端返回 125。后台任务不会给未知签名或未知链接放行，也不会为修复副本修改 Santa 规则、系统代理或 macOS 隐私授权。

[更新复核验证记录](docs/CLAUDE-AUTO-REVIEW.md)包含可复现的独立目录演练和覆盖范围。

在具备独立 CLI 和 Desktop 样本的测试机上，用普通身份运行 `/usr/bin/python3 -IB scripts/verify-santa.py`。它在临时目录构造改名及更新样本，通过挂起启动和本地 Santa 日志核对拒绝原因，可能产生本机拦截提示。参见[验证记录](docs/SANTA-VERIFICATION.md)。

## Claude Code CLI（0.5.20）

首次启用或需要重启服务时，选择「停止网关并断网」，再重新打开 Clash Monitor 启用系统保护。等待检测通过后，在项目目录运行以下命令。控制台的「Claude Code → 在终端启动」和菜单栏的「打开 Claude Code」也可从个人主目录新开会话。

```sh
claude-guard --version
claude-guard
claude-guard --help
```

安装脚本会创建 `~/.local/bin/claude-guard`，已有同名文件会保留。若终端找不到命令，可以使用完整路径 `~/.local/bin/claude-guard`。默认安装保留普通 `claude` 入口、shell 配置和系统代理。只有通过保护入口新启动的会话才受保护。

启动器优先查找 PATH 和常用安装位置中的原生 Claude Code，再按版本从新到旧检查 Claude Desktop 的本机 CLI。仅接受 Anthropic 签名及程序标识验证通过的可执行文件。仅有 npm 脚本或 shell 别名时，请安装[官方原生 CLI](https://code.claude.com/docs/en/setup)。本项目不分发 Claude Code。

### 可选接入归墟管理的本机命令

如已由归墟安装 Claude Code，可在项目目录运行 `/usr/bin/python3 -IB scripts/connect-claude.py schedule`。此操作检查官方签名，保存两个原始符号链接的目标，当前网关和命令不变。使用 `/usr/bin/python3 -IB scripts/connect-claude.py status` 查看状态。

下次停止网关并重新打开已安装的 Clash Monitor 后，网关取得独占锁，再将 `~/.local/bin/claude` 与 `~/.quixu/bin/claude` 接入保护入口。此时直接运行 `claude` 即可。系统保护尚未启用或检测未通过时，启动器拒绝运行。已运行的独立会话需要退出重开。绑定后默认使用归墟原有的 npm 包内程序，并在每次启动前验证签名。安装包缺失或签名失效时不会改用桌面版。

若归墟包内的 `node_modules/.bin/claude` 仍指向官方原始相对路径，接入时也会切换这个链接，撤销时一并恢复。归墟重装 CLI 后，已接入的网关每 5 秒复查入口，只尝试恢复已登记的原始链接，其他文件或目标保留不动。出现入口变更提示时请使用 `claude-guard`。链接修复只方便日常使用，不防止更新与修复之间的直启。使用 `/usr/bin/python3 -IB scripts/connect-claude.py restore` 可撤销待生效设置，或恢复已接入的原始链接。撤销后普通命令不再自动受到保护。

### 自定义 CLI 与网关外进程

自定义工具可把启动程序设为 `~/.local/bin/claude-guard`，并通过第一个参数 `--cm-executable` 指定原生 Claude Code 的绝对路径。下面的示例需要换成实际路径。

```sh
claude-guard --cm-executable "/path/to/official/claude" --version
```

自定义路径与默认入口使用相同的进程组和签名验证。指定文件不合格时拒绝启动，没有其他版本回退。直接执行原始二进制、从 Finder 启动普通应用或使用其他启动器，不会因为文件名相同而自动获得防火墙身份。

控制台每秒抽样当前用户进程的签名标识和开发团队，按已知 Claude 标识查找专用组外的进程。发现时在菜单栏和控制台提示并记录 PID。短时进程、签名不可读、重签名、解释器脚本、未登记标识可能不被识别。检测不拦截首次请求，也不会通过关闭网关来中断无关会话。

### 已知原始程序的直启限制

单独的 `scripts/claude-execution.py` 可对当前桌面用户拥有的指定原生文件实施执行权限限制。普通安装不会自动应用。先核对文件清单、签名和当前用户，再决定是否启用。该操作可能影响原版图标、其他用户、自动更新和第三方集成。启用后请通过 Clash Monitor、Claude Gateway 或已接管的 CLI 命令启动。

```sh
/usr/bin/python3 -IB scripts/claude-execution.py inspect --uid "$(id -u)"
sudo /usr/bin/python3 -IB scripts/claude-execution.py protect --uid "$(id -u)"
```

工具只处理固定位置和预期 Anthropic 签名标识的文件，拒绝非预期的所有权、权限、符号链接以及无法完整核对的硬链接。独立 CLI、内置 CLI 和两份桌面应用分别备份到管理员私有目录。保留原始文件数据、哈希、设备号、文件节点、路径、所有权和权限，备份本身不可执行。每批切换到 root 和专用组，模式为 0754。普通账户保留读取权限，普通直启被拒绝。未设置 setuid 或 setgid 位。工具随后复查普通组和专用组的执行权限、文件内容及签名。若某批失败，会尝试回滚该批，并单独报告回滚异常。

恢复时按成功批次的备份目录名分别运行以下命令。工具先核实原路径、文件节点和内容，不会用旧文件覆盖新版本。

```sh
sudo /usr/bin/python3 -IB scripts/claude-execution.py restore --uid "$(id -u)" --backup "备份目录名"
```

限制跟随已处理的文件节点，包括指向同一文件的别名或硬链接。新下载、复制或更新替换的文件需要重新核验。管理员、脚本形式的其他客户端、系统服务代发与非 TCP/UDP 协议不在这项执行权限或现有 PF 规则的完整覆盖范围内。

### 已安装版本的目录保护

`scripts/claude-directories.py` 可独立限制已验证的 Claude 安装目录。macOS 在访问内部文件时检查目录的搜索权限，覆盖该目录内新建、改名和原子替换的程序。普通用户无法进入，Clash Monitor 的专用组可进入并在目录内更新。目录根加有拒绝删除的 ACL，替换整个安装目录或由普通身份执行更新可能失败。其他应用的目录、通用下载目录和系统代理均不修改。

适用位置为系统和个人应用程序目录中的 Claude.app、Claude 与 Claude Twin-3p 的 claude-code 目录，以及归墟的 Claude 包专用 `node_modules/@anthropic-ai`。工具核对签名和内容，跳过不存在的目录。若发现非 Claude 包、路径重定向或已有不兼容的权限，则停止。安装前备份目录身份、属主、权限和 ACL，不复制或替换用户数据。应用包内只核对执行权限，CLI 目录另用无网络行为的测试程序验证普通执行被拒、专用组可执行，并测试原子替换。

```sh
/usr/bin/python3 -IB scripts/claude-directories.py inspect --uid "$(id -u)"
sudo /usr/bin/python3 -IB scripts/claude-directories.py protect --uid "$(id -u)"
sudo /usr/bin/python3 -IB scripts/claude-directories.py verify --uid "$(id -u)" --backup "dirs-备份目录名"
sudo /usr/bin/python3 -IB scripts/claude-directories.py restore --uid "$(id -u)" --backup "dirs-备份目录名"
```

恢复时按目录文件节点和当前权限核对，保留目录下的新版文件。若同时启用了原文件限制，先恢复目录权限，再按需恢复原文件权限。目录之外的副本、外部硬链接、祖先目录被整体替换、已打开的文件描述符、管理员和系统服务不在这个边界内。只启用目录限制时，直接在下载目录打开独立程序仍可能绕过网关。不要把进程告警或入口修复视为全机启动前拦截。

### 受保护启动与联网

启用保护时，固定助手先切换至当前登录用户，清除附加组并进入专用防火墙组，再开始接收终端请求。启动器与网关通过用户私有的 Unix 套接字核对身份和 PID，启动时及签名验证后分别检查防火墙、TUN、代理和 VPN 状态。网关不可用时拒绝启动，终端返回 125。参数、环境和标准输入输出在终端与专用组工作进程之间传递，网关日志仅记会话进程号和拒绝原因。CLI 自身的历史和日志仍由 Claude Code 管理。

每个会话保留工作目录、参数、文件创建掩码、管道、终端交互和退出状态。大小写 HTTP、HTTPS 与 ALL 代理变量统一指向受保护端口，大小写 NO_PROXY 均清空。继承专用身份的子进程同样受 TCP / UDP 规则约束，无法使用 HTTP 代理的工具可能连接失败。网关退出时现有会话保持原防火墙限制，恢复同一端口后可重连。界面计数仅包含本轮网关登记的 CLI 会话。外部应用、系统代发和既有 ICMP 限制见[网络隔离覆盖审计](docs/NETWORK-ISOLATION-AUDIT.md)。

## 性能与稳定性（0.5.16）

构建 26 进一步校验 VPN 报告。只有报告中的网络设备与当前设备一致、五项必检通过且出口明细确认安全时，网关才接受成功结果。摘要与出口明细矛盾、设备不匹配时立即阻断并记录原因。内置 Mihomo 控制接口在拒绝请求时会先读完长度合规的请求体，避免客户端在写入途中断开。

Claude 的 disclaimer 辅助程序调用系统 `/bin/ps` 时，快照可能短暂出现有效 UID 为 0 的记录。0.5.28 起，原生监测组件在取得进程快照时就核对该进程的完整路径、启动时间、真实用户和专用组，并把两级父进程的身份、启动时间和路径与本轮快照核对。只有同一快照内唯一的异常进程通过核验且无子进程时，网关才会暂停双向转发并等待退出。进程名、Santa 历史记录和上次的核验结果均不能用于放行。

等待退出通知最多占用首轮采样起的 120 毫秒，整轮限 200 毫秒。复查确认原进程已经退出、防火墙与进程树正常、现有健康检查仍有效，才恢复原连接。超时、身份无法核实、重复异常或明确的保护失败仍阻断并关闭连接。日志会区分路径不可读、进程身份变化、父进程核验失败和复核超时等情况，不记录命令参数。

安装包通过 macOS 原生接口读取进程身份、父子关系、启动时间、网卡状态和地址，保留实际路由检查。TUN 查询遇到单次读超时时，最多在原 1.1 秒内复查一次。明确失败不重试，2 秒有效期不延长。出口暂时不可用且网关已经关闭时，保留检测进程，重试仍重建网络连接。

Rust 检测组件只复用未发生变化的监听字段，配置写入、替换、移除和访问异常都会触发重新读取或拒绝。每次仍读取实时代理图并验证所有路径。详情见[性能基准和验证范围](docs/PERFORMANCE-0.5.16.md)。

## 持续防护与自动恢复（0.5.13）

[本机验证记录和适用范围](docs/CONTINUOUS-PROTECTION.md)

授权自检通过后，随网关运行的管理员助手每 0.75 秒只读核验 PF 启用状态、顶层规则、专用锚点和受保护进程树的真实与有效 UID / GID。只比较经过自检的规则，监测期间不改系统代理、路由、其他应用或 PF 规则。控制台显示最近核验的进程数。网关结束后监测助手退出，无需常驻系统服务。

明确异常或监测通道断开时，网关立即停止转发并关闭受保护连接。超过 2.5 秒没有有效样本时，数据转发也会拒绝放行。采样恢复后，仍须重新验证出口并连续两次通过 HTTPS。监测助手退出时需重新授权。规则被删除时可点击「启用系统保护」重新安装。手动断网仍需手动解除。

监测按专用组和父子关系识别进程，使用启动时间区分复用的 PID，并跟踪已观察到的孤儿进程。只读取身份与亲缘信息，不记录命令参数。轮询无法保证发现采样间隔内的短命进程，也无法代替被人为关闭的内核过滤层。网关断流只能控制通过它的流量。ICMP、系统服务代发和控制台以外启动的应用不在全覆盖承诺内。

IPinfo 等来源返回 HTTP 429 后，按来源独立退避 60、120、240、480、900 秒。数字形式的 Retry-After 可延长等待，最长 900 秒。验证成功的来源解除退避。跳过的来源不给出成功证据，其余来源仍并发实查。任何明确不安全结果优先，全部不可用仍执行原有的有界重试及阻断。路径变更后立即唤醒出口检查，并丢弃旧路径的在途结果。

## 可选的 Clash Chromium 原型

双击 `~/Applications/Clash Chromium.app`，控制台会等待系统防火墙、专用代理路径和出口必检通过，再用固定的本地网关端口和专用进程组启动随附的 Chromium。它使用 `~/Library/Application Support/ClashChromium/Profile` 保存自己的浏览器资料。通过控制台或 Claude Gateway 启动的 Claude、通过控制台启动的 Clash Chrome 也使用此网关。手动断网作用于该组的受保护应用。

浏览器工具栏的「代理」按钮打开内置页面。**代理组**显示当前 Clash 的代理组、选中节点和已有延迟记录，并支持切换手动选择组。**保护与日志**显示 TUN、VPN 必检和最近的网关日志，提供立即断网与重新检测。两页通过本地消息接口工作，网页流量被阻断时也可使用。切换会更新共用的 Clash 代理组，仍受专用入口校验约束。

### 内置 Mihomo（0.7.0 原生 `cm-helper` 监管 · 实验性 opt-in）

0.7.0 将内置 Mihomo 从早期 `CFC_MIHOMO_BUNDLE` / `ClashChromium/mihomo-profile.json` 原型彻底重构为原生受管模式，不再自动扫描或隐式切换已有用户，须在「设置向导」或「代理」页显式启用并确认边界披露。配置通过「代理」页的离线预览确认流程导入（仅本地 YAML、`vless://` / `trojan://` 或一次性显式迁移本机 Verge 配置），由 `cfc-gateway` 与 `cm-helper` 写入最小化 JSON 配置并在 `nobody` 身份下监管运行。

内置 Mihomo 在 `127.0.0.1:17893` 仅监听回环并强制 256-bit 会话凭据鉴权（`V0_zero_geo`，不携带外部 Geo 数据库）。受保护进程只能通过 `cfc-gateway` 专用端口出站，UDP、IPv6 直连和其他本地端口由专用组 PF 规则阻断。随附内核关闭 TUN、自动路由与系统代理写入，不接管宿主机流量。网站 DNS 经代理远端解析，域名型节点自身的引导解析须在两档显式策略（`ip_only` / `explicit_doh`）中选择且不可达时 fail-closed。节点变化、内核退出、防火墙规则变化或助手失联会立即撤销放行租约，停止网关时 `cm-helper` 终止内核进程组并清理运行时目录。

构建包含内置 Mihomo 的 0.7.0 应用包时，按 [0.7.0 发布前门禁清单](docs/RELEASE-0.7.0-CHECKLIST.md) 定稿 `scripts/mihomo-pin.json`（及根目录 `LICENSE`）后，传入 `CFC_MIHOMO_DIR=/path/to/pinned-mihomo-dir bash build.sh`（正式发布使用 `/usr/bin/python3 -IB scripts/release.py --sign --with-mihomo /path/to/pinned-mihomo-dir`），`build.sh` 会将 `mihomo` 嵌入 `Contents/Helpers/mihomo` 并在编译期把签名摘要钉死到 `cm-helper`。若另需实验性的 Clash Chromium 浏览器封装，可独立设置 `CFC_CHROMIUM_APP=/path/to/Chromium.app`（与内置 Mihomo 解耦）。

## VPN 强制启动门禁（0.5.0 · Rust）

启动前执行以下五项检查，必须全部通过：

1. 实际 Clash TUN 已启用、设备与路由一致，抽查两个 IPv4 公网范围均进入同一 utun。Clash 使用更具体路由，物理默认 en0 本身不作为失败依据。
2. api.anthropic.com 解析到的 IPv4 地址全部路由至该 utun。
3. 经已验证的 Clash 7893 专用入口查询到有效公网出口、国家已知且不在中国境内。Mullvad 出口标识不作为 Clash 的通过条件；无法查询、国家未知、国内出口均不通过。
4. 实际应用启动环境的全部 HTTP(S)/ALL 代理固定为网关，NO_PROXY 为空，不继承其他绕过项或代理值。
5. Anthropic DNS 查询必须成功，结果有效，不能忽略失败或把 None 当作通过。Clash fake-IP 地址可用于对应 TUN 路由校验。

启动器在管理员授权和防火墙自检后，再运行一次不带特权的用户会话检查；检查未通过时不会创建应用进程。检查后再次核对实际 TUN 和专用代理路径。0.5.12 后台检查完成后间隔 8 秒重检，成功结果最多有效 45 秒。仅出口查询暂时不可用、其余四项通过且上次结果仍有效时，保留连接并在 1 秒后重试一次；失败不续期，重试用尽或过期时阻断。明确不安全的出口、证书验证失败、TUN / 代理路径或其他必检失败仍立即阻断。首次启动没有成功记录时保持阻断。TUN 另按原有快速监测逻辑处理，VPN 的定期检查不替代它。详见 [出口查询与恢复](docs/EXIT-RECOVERY.md)。

五项检查在随 App 打包的原生 Rust 后端 `Contents/MacOS/cfc-checks` 中执行，使用 Tokio / reqwest 与 macOS TLS 信任库。无需 Python 检测依赖、httpx、API Key 或 --live 收费调用。出口与连通探测经专用 Clash 入口进行，应用网关在检查通过前保持阻断，避免“先开放网关才能检查”的依赖循环。0.7.0 由 `cfc-gateway` 与控制台直接调用 `cfc-checks`（运行时零 Python 依赖；`Sources/vpn_check.py` 仅保留于源码仓库供 0.6.2 基线回归测试使用，不打包进 `.app`），`cfc-checks` 不可用或返回不完整结果时拒绝放行，没有旧检测逻辑回退。

此条件检查“境外公网出口”，不等于验证 Anthropic 的全部服务地区、账号或模型权限。Finder/CLI 直接启动原版程序的系统级拦截限制仍按下文保护范围说明。

## 控制台内检测（0.5.1）

0.5.2 统一了三个页签的界面：共用深灰背景、绿色状态色、字号、卡片与按钮，移除检测站点标志、装饰图案、重复页头和独立主题切换。原有检测结果、存储键和应用资料保留；此版本不修改网关、防火墙或启动检查规则。

0.5.3 修复检测暂停与操作无反馈：检测后端接收控制台的网关状态，只有系统保护、TUN、五项必检、手动开关与网关放行全部满足、状态未过期且实际 TUN/本地端口仍就绪时才探测。网页不能注入这一内部状态。移除了检测页额外的 Claude 健康接口门禁，单个站点失败不再取消其他站点。所有外部请求仍只通过既有网关，无直连或 7893 回退。

未启用系统保护时明确显示原因，并提供切回保护状态的按钮；不会替用户启用保护或启动应用。快速检测默认为一轮且不预热，单站超时 6 秒，出口/DNS 请求超时 8 秒。请求复用连接；开始与中途暂停不会清空未重测站点的旧结果，暂停也不会更新为虚假的完成时间。

控制台顶部提供「保护状态 / Claude 检测 / 网络连通」三个页签，所有内容在同一个主窗口中切换。切换不会新建窗口、重新加载 WebKit 或重启检测后端。原 `Clash Monitor Checks.app` 仅保留兼容入口，自动切到主控制台的 Claude 检测页签：

- Claude 环境页：双域出口、DNS 多源样本、本地六项区域信号、说明及 FAQ。
- 网络连通页：48 站、四个区域分组、预热加 8 轮测量、分组刷新、延迟中位数，支持单轮快速检测。

页面、CSS、JS、站点目录均在 App 内，不嵌入原站，也不加载远程页面代码。HTTPS 检测由 Rust 后端以固定白名单经当前网关执行，无直连回退，保持 TLS 校验、禁止重定向，并限制并发、超时与响应大小。网关未放行时保持暂停，页面与结果仍保留；持久化 WebKit 数据存储和本地结果不随断网重建。原应用资料不变。

更新安装时仅读取旧检测窗口自己的三个本地存储键，将检测结果、页面选择与主题复制到 Support/checks-state.json（0600，原子写入），原 WebKit 存储保留。切换页签或重开控制台不会清空结果，后端崩溃或检测暂停也不会清理 Claude / Chrome 的资料。

WebRTC STUN 未执行，页面明确显示“未实测”，不会把没有样本标成安全。此环境指纹来自控制台内 WebKit 检测区域，不能当作 Claude/Chrome 的内部指纹或官方风险判断。

## 断网与恢复（0.3.4）

TUN 关闭或代理失效时立即关闭已有转发连接。新的代理请求仅在本地等待，不建立上游连接，也不向 Clash 发送数据；TUN 与代理连续两次新检测通过后，等待请求沿用原 TCP 连接继续。手动断网需点击「重新检测」后才能恢复，后台检测成功不会绕过手动阻断。

本地等待上限为 120 秒、最多 128 个连接，接收缓冲受 StreamReader 上限控制。应用自身也可能更早超时；已经失败的页面或流式请求仍可能需要点一次重试／刷新，本工具不重放已失败的业务请求，也不要求退出全部应用。

网关端口保存在 Support/gateway.json，重开控制台继续使用原端口，并通过真实／有效 UID、GID、可执行文件、专用 Chrome 资料路径及代理地址核对已有受保护主进程。端口被占用时拒绝换用新端口。重开控制台默认自动请求防火墙自检，已有受保护进程可以留在原窗口。普通 TUN 开关或手动断网／恢复不需要重开控制台。

## Dock 统一入口（0.3.2）

Dock 原有 Claude 项已原位指向 `~/Applications/Claude Gateway.app`，显示为「Claude · 受保护入口」。这个小入口只向 Clash Monitor 发送固定启动请求；控制台未运行时先打开控制台并完成系统保护授权，TUN 与代理通过检测后才启动原版 Claude。入口失败时不退回直接启动。

已有受保护 Claude 时，重复打开入口只切回同一进程；即使当前手动断网，也不会因此解除阻断。Chrome 继续使用独立资料目录、独立进程，不复用普通 Chrome。

仅替换 Dock 入口时，Finder、命令行、其他副本仍能直接启动原版 Claude，且这类启动不受当前网关保护。启用 Santa 后，签名匹配的外部启动会被拒绝。若发现这类实例，控制台拒绝将其冒认为受保护进程，需要先退出再从统一入口启动。没有修改原版 Claude 的代码、签名、标识或更新机制。

安装并替换 Dock 入口可运行 `bash install.sh --dock`。不带 `--dock` 只安装程序。Dock 替换前备份在 Support/backups/dock-*，其他图标入口及顺序保留。入口为独立的小程序，原版 Claude 运行时可能另有正常运行图标；该图标对应真实的原版进程。

## 强制限制

- 提权助手先通过 `launchctl asuser` 回到当前用户的桌面 bootstrap / audit 会话，再降权设置专用组；仅切换 UID 不足以访问该用户的登录钥匙串。启动前只读检查桌面会话及默认钥匙串已解锁、可读写，否则取消启动，避免应用无法解密或保存登录令牌。
- 降权前清空附加组，设置专用真实、有效组身份，再切回当前普通用户；应用不以 root 运行。
- 局部 PF 锚点只允许该组连接指定网关的 IPv4 回环 TCP 端口，其余 TCP/UDP（含 IPv6、DNS、QUIC、其他本地代理）阻断。
- 每次启用、启动前实际自检：网关可达，对照本地端口不可达，IPv6 与 UDP 被阻断，切回 staff / root 的尝试失败，子进程继承限制。自检失败拒绝启动。
- 用原生 `cm-helper`（静态链接 `Sources/status.c`）与 `cfc-cli` 降权和执行受保护应用（零 Python 运行时依赖），通过 `LOCAL_PEERTOKEN` 握手、执行确认管道及进程真实/有效组、进程状态、可执行文件共同验证启动，避免把立即退出的应用显示成保护中。
- 网关关闭或崩溃后，系统规则保留，受保护进程不能改连 Clash 7893 或其他出口。修改应用代理设置不会移除这些规则。
- 保留 Chrome / Electron 原有沙箱，没有使用 `--no-sandbox`。

## 性能与稳定性（0.5.10）

代理图校验消除共享组的重复遍历，入口元数据按文件变更自动失效。TLS 已通过后的短暂响应超时也进行有界重试，保护失败与健康过期仍按原条件阻断。实测数据、性能适用范围与复现命令见 [性能验证](docs/PERFORMANCE.md)。

## TUN 与代理检测

读取正在运行的 Clash Verge 主内核的 Unix 控制器，核对 TUN 开关、自动路由、utun 设备 UP/RUNNING、设备地址及实际路由。每轮完成后间隔 0.5 秒，单次查询最长约 1.1 秒；状态有效期 2 秒。关闭、不可确认或过期时，关闭受保护应用的现有网关连接，拒绝新连接。

网关固定转发到既有的 7893 专用 mixed listener。只读检查该 listener 固定指向代理组，运行中该组所有路径均为代理节点，不含 DIRECT、未知路径或循环；检查失败保持阻断。不读取、输出节点密码，也不写 Clash 配置。

0.5.13 使用常驻 Rust 进程经专用入口请求 Claude robots.txt，复用经过系统信任库验证的 TLS 连接，要求 HTTP 200 并完整读取有大小上限的响应。每次探测与重试仍重新验证当前代理路径。普通入口常规请求最多 4 秒，超时后用新连接重试一次，最多 7 秒。整轮仍限 15 秒，含路径核验。内置 Mihomo 保留单次 8 秒和整轮 23 秒上限。离线恢复时用新连接复检，两次成功间隔缩短到 0.5 秒。

空闲健康结果仍有效 9 秒。只有在健康状态下已开始的这一轮检查，可以使用有上限的在途等待窗口，避免重试被旧计时器打断；检查失败或卡死不能续期。TUN、代理路径、VPN 必检明确失败及手动断网会立即取消等待窗口并阻断；0.5.12 对单独的出口查询暂时不可用按上面的有界规则处理。恢复联网仍要求连续两次新检测成功，手动断网仍需手动解除。实现、边界与测量记录见 [健康检查与恢复验证](docs/HEALTH-RECOVERY.md)。

## 保护范围

0.5.12 的独立管理员审计确认 TCP/UDP 限制通过对照测试，但 ICMP 在隔离身份中仍可通信。本版本不提供全协议、全部代发路径的无泄漏保证。实际证据、兼容性尝试与未完成边界见 [网络隔离覆盖审计](docs/NETWORK-ISOLATION-AUDIT.md)。

这是专用启动进程及继承身份子进程的 TCP/UDP 出口限制，不是所有启动方式的全系统按应用透明拦截。普通入口重新启动的应用、Cowork 虚拟机、外部浏览器、通过 macOS 系统服务代发的请求、获得额外权限或不继承身份的进程不在本版范围内。管理员关闭或修改 PF 也会改变保护。

如果要求这些路径全部覆盖，需要另行实现并签名部署相应系统网络扩展；本版不声称已具备这种能力。退出网关不会关闭正在运行的应用，但它们仍被局部防火墙限制。

## 构建与验证

构建与测试需在 Apple Silicon Mac 上设置与当前编译器匹配的 `SDKROOT`；若 `cargo` 不在默认 `PATH` 中，请先加上 `export PATH="$HOME/.cargo/bin:$PATH"`（`build.sh` 与 `scripts/release.py` 也支持 `CARGO` 环境变量）。全部 Rust 工作区（`checks-rs`、`gateway-rs`、`helper-rs`）均使用 `checks-rs/Cargo.lock` 中已离线缓存的精确锁定版本（`--offline --locked`，不发起 crates.io 外网请求）。注意 `tests/test_m4_bundle_and_070.py`（包含在 `unittest discover -s tests` 中）校验 `build/*.app` 产物，运行完整 Python 测试集前请先执行 `bash build.sh`：

```sh
export PATH="$HOME/.cargo/bin:$PATH"
export SDKROOT="$(/bin/bash scripts/macos-sdk.sh)" MACOSX_DEPLOYMENT_TARGET=13.0
cargo test --release --offline --locked --manifest-path checks-rs/Cargo.toml
cargo test --release --offline --locked --manifest-path gateway-rs/Cargo.toml
cargo test --release --offline --locked --manifest-path helper-rs/Cargo.toml
bash build.sh
/usr/bin/python3 -IB tests/compare_gateway.py
/usr/bin/python3 -m unittest discover -s tests -v
/usr/bin/python3 -IB scripts/verify-062-handoff.py --json
/usr/bin/python3 -IB tests/run_setup_flow.py
/usr/bin/python3 -IB tests/run_handoff.py
/usr/bin/python3 -IB tests/run_native_handoff.py
node tests/test_checks_frontend.cjs
```

需要更新本机测试应用时，执行 `bash build.sh` 或 `bash install.sh`（注意：上述离线编译与单测命令不会替换正在运行的应用；当前过渡期内仓库仍保留 `Sources/*.py` 以运行 0.6.2 基线回归及 `tests/compare_gateway.py` 跨语言对照，0.7.0 零 Python 打包由 `build.sh` 在成品 `build/Clash Monitor.app` 中省略 `.py` 文件并接入原生二进制）。

发布维护者可以在依赖缓存与 Rust 标准库版权文档就绪后，在干净的 Git 工作区运行 `/usr/bin/python3 -IB scripts/release.py`（需要签名时加 `--sign`，附带 Santa 官方包加 `--with-santa 目录路径`）。脚本从当前提交重新构建，生成 ZIP 与独立 `SHA256SUMS*.txt` 清单，不会自动安装或上传。**0.7.0 正式发布前仍需完成的主仓库 `LICENSE` 裁决、固定版 arm64 Mihomo `--with-mihomo` GPLv3 §6(d) 源码归档构建、隔离机 M-1 Gate 1/2 `sudo tcpdump` + `geo-check`/`zip-budget` 与 72 小时浸泡测试，详见 [0.7.0 发布前门禁清单](docs/RELEASE-0.7.0-CHECKLIST.md)。**

原生控制台使用 SwiftUI / AppKit / WebKit，网关、检测与保护助手使用 Rust（`gateway-rs`、`checks-rs`、`helper-rs`），并静态/动态提供 `Sources/status.c` 原生 Darwin 监听与对端核验接口；当前构建目标为 Apple Silicon（`arm64-apple-macosx13.0`），SDK 默认优先使用 `scripts/macos-sdk.sh` 检测的已验证版本，也可通过 `SDKROOT` 指定。首次离线准备依赖缓存时需预先执行 `cargo fetch --locked --manifest-path checks-rs/Cargo.toml`。安装脚本会在替换前备份旧 App，不自动关闭用户应用或更换浏览器入口。

实际内核隔离自检使用另一组身份及另一局部锚点，结束后仅清理测试锚点，不清空全局规则。真实 Chrome 验证使用临时资料目录，不动原有窗口与登录资料。

| 文件 | 用途 |
| --- | --- |
| Sources/App.swift | 原生窗口、菜单栏与网关连接客户端 |
| gateway-rs/src/ | 0.7.0 Rust 常驻网关、策略状态机、Tokio 围栏转发、Digest V2 与 `console-v2.sock` |
| helper-rs/src/ | 0.7.0 统一最小化 root 保护助手（PF/进程/Santa 审计与内置内核监管，零 YAML 解析器） |
| checks-rs/src/ | Rust 五项必检、HTTPS 检测、监听配置复用和结果持久化 |
| Sources/ConsoleView.swift | 控制台各页面和持久保留的检测区域 |
| Sources/Setup.swift | 首次设置、原生组件与权限诊断、快捷入口检查 |
| Sources/ChecksApp.swift | 内嵌检测视图及受限 WebKit 桥接 |
| Sources/status.c | Darwin 进程身份、接口地址、`cm_owns_listener` 与 `cm_peer_audit_info` |
| Sources/*.py（0.6.2 基线保留） | 0.6.2 网关/更新/自动切换对照参考实现（供回归测试与 `compare_gateway.py` 使用，0.7.0 运行时包不打包 `.py`） |
| tests/compare_gateway.py、tests/fixtures/gateway/ | 0.6.2 Python 与 0.7.0 Rust `PolicyEngine` 确定性跨语言对照测试 |
| scripts/m1_verify_dns_and_geo.py | M-1 DNS/ICMP 抓包计划分析、离线 Geo 裁剪检查与轻量 ZIP 预算校验 |
| docs/RELEASE-0.7.0-CHECKLIST.md | 0.7.0 公开打标前人工裁决、GPLv3 §6 与隔离机硬件门禁清单 |
| ~/Library/Application Support/ClashForClaude/applications.log | 应用启动日志 |
| ~/Library/Application Support/ClashForClaude/gateway.log | 网关阻断、失败阶段、错误码和重试结果，日志自动轮转 |
| ~/Library/Application Support/ClashForClaude/backups/ | 历次 App 备份 |

旧版本曾保存节点配置于 Support/runtime；0.3 起不读取该目录，不启动其中内核。旧备份予以保留供恢复。

## 卸载

启用过 Santa 时，先完全退出 Claude Desktop、受保护 CLI，并在菜单栏选择「停止网关并断网」。若已接入 Desktop 缓存，先在仓库目录运行 `sudo /usr/bin/python3 -IB scripts/claude-cache.py restore --uid "$(id -u)"` 恢复原路径。恢复时核对链接与原件，保留期间的更新。请勿删除专用目录内的缓存原件。删除控制台不会移除 Santa 规则。通过 Santa 工具仅移除本项目管理、注释为 `Clash Monitor Claude v1` 且标识和表达式匹配的规则，保留其他策略。若单独应用过文件或目录限制，再按相应备份恢复。

保存工作，退出受保护应用并选择「停止网关并断网」。确认没有专用身份进程后，管理员仅清理本 App 锚点：

```sh
sudo /sbin/pfctl -a "com.apple/clashforclaude-$(id -u)" -F rules
```

不要清空全局 PF 或关闭整个 PF。删除 `~/Applications/Clash Monitor.app` 即可；日志、旧配置和备份按需另行清理。

## 源码范围

本仓库包含应用源码、构建及安装脚本、测试与依赖锁文件。本机诊断记录、用户资料、代理配置和构建产物不进入版本控制。**当前主仓库尚未指定开源许可证（未创建根目录 `LICENSE`）**；随 0.7.0 成品包分发 GPLv3 Mihomo 前须按 [0.7.0 发布前门禁清单](docs/RELEASE-0.7.0-CHECKLIST.md) 完成许可证裁决并提交。
