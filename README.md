# Clash Monitor

macOS 本地网关，统一保护从控制台启动的 Claude Desktop 与 Clash Chrome。

```
受保护应用（专用进程身份）→ 本地网关 → 现有 Clash 127.0.0.1:7893 → 代理节点
                       其他 TCP / UDP / IPv6 出口全部阻断
```

主程序连接现有 Clash Verge / Mihomo。请先启用 TUN，并配置仅监听 127.0.0.1:7893、固定指向纯代理组的 mixed listener。此项目不包含代理订阅、节点凭据、Chromium 或 Mihomo 二进制。

项目原名 Clash for Claude。应用与仓库更名为 Clash Monitor，现有 Application Support/ClashForClaude 数据目录、bundle ID、URL scheme 和 PF 锚点继续沿用，便于兼容既有用户资料。

提供实验性的 Clash Chromium 打包脚本，详情见下文。

## 使用

打开 `~/Applications/Clash Monitor.app`，点击「启用系统保护」，完成 macOS 管理员授权。等待实际 TUN、代理和 VPN 五项必检全部通过。首次接管通过普通入口打开、尚未受保护的应用时，保存工作并退出该应用，再从「保护并启动」进入。已受保护的 Claude / Clash Chrome 不需要为恢复联网而退出。普通 Chrome 使用其他资料目录，不受这些进程规则影响。

仅通过本控制台启动、继承专用身份的进程受保护。已运行的普通窗口无法补加身份，控制台会拒绝复用它们；已有受保护进程可以重新识别并继续使用。

## 可选的 Clash Chromium 原型

双击 `~/Applications/Clash Chromium.app`，控制台会等待系统防火墙、专用代理路径和出口必检通过，再用固定的本地网关端口和专用进程组启动随附的 Chromium。它使用 `~/Library/Application Support/ClashChromium/Profile` 保存自己的浏览器资料。通过控制台或 Claude Gateway 启动的 Claude、通过控制台启动的 Clash Chrome 也使用此网关。手动断网作用于该组的受保护应用。

浏览器工具栏的「代理」按钮打开内置页面。**代理组**显示当前 Clash 的代理组、选中节点和已有延迟记录，并支持切换手动选择组。**保护与日志**显示 TUN、VPN 必检和最近的网关日志，提供立即断网与重新检测。两页通过本地消息接口工作，网页流量被阻断时也可使用。切换会更新共用的 Clash 代理组，仍受专用入口校验约束。

### 内置 Mihomo

首次升级请关闭之前由旧网关启动的受保护应用及控制台。打开 Clash Chromium 后按 macOS 提示授权。首次启动从本机已生效的 Clash 配置导入节点、代理组和规则，并在 `~/Library/Application Support/ClashChromium/mihomo-profile.json` 保存权限为 `0600` 的副本。节点切换由内置 Mihomo 处理，并保存到私有选择文件。

内置 Mihomo 在 `127.0.0.1:17893` 运行 GLOBAL 模式和固定代理组。受保护进程只能连接独立的本地网关端口，UDP、IPv6 直连和其他本地端口由专用组规则阻断。随附内核关闭 TUN 和自动路由，系统路由、DNS 设置和系统代理由原有程序管理。网站 DNS 经代理，节点本身的域名通过独立的加密 DNS 解析。代理路径、出口、应用隔离和 HTTPS 必检通过后才允许访问网络。节点变化、内核退出、防火墙规则变化或监督进程失联会使旧放行结果失效。退出 Clash Monitor 时，管理进程停止内核并清理运行目录。

构建时提供 Apple Silicon `Chromium.app`，并把 Mihomo 可执行文件、许可证、来源说明和四个地理数据库放入同一目录。使用 `CFC_CHROMIUM_APP=/path/to/Chromium.app CFC_MIHOMO_BUNDLE=/path/to/mihomo-bundle bash build.sh`，改用 `bash install.sh` 可同时安装控制台和浏览器入口。打包脚本会在需要时为随附副本添加本机签名。上游 Chromium snapshot 供原型验证使用，更新引擎需要重新打包。

## VPN 强制启动门禁（0.5.0 · Rust）

启动前执行以下五项检查，必须全部通过：

1. 实际 Clash TUN 已启用、设备与路由一致，抽查两个 IPv4 公网范围均进入同一 utun。Clash 使用更具体路由，物理默认 en0 本身不作为失败依据。
2. api.anthropic.com 解析到的 IPv4 地址全部路由至该 utun。
3. 经已验证的 Clash 7893 专用入口查询到有效公网出口、国家已知且不在中国境内。Mullvad 出口标识不作为 Clash 的通过条件；无法查询、国家未知、国内出口均不通过。
4. 实际应用启动环境的全部 HTTP(S)/ALL 代理固定为网关，NO_PROXY 为空，不继承其他绕过项或代理值。
5. Anthropic DNS 查询必须成功，结果有效，不能忽略失败或把 None 当作通过。Clash fake-IP 地址可用于对应 TUN 路由校验。

启动器在管理员授权和防火墙自检后，再运行一次不带特权的用户会话检查；检查未通过时不会创建应用进程。检查后再次核对实际 TUN 和专用代理路径。0.5.12 后台检查完成后间隔 8 秒重检，成功结果最多有效 45 秒。仅出口查询暂时不可用、其余四项通过且上次结果仍有效时，保留连接并在 1 秒后重试一次；失败不续期，重试用尽或过期时阻断。明确不安全的出口、证书验证失败、TUN / 代理路径或其他必检失败仍立即阻断。首次启动没有成功记录时保持阻断。TUN 另按原有快速监测逻辑处理，VPN 的定期检查不替代它。详见 [出口查询与恢复](docs/EXIT-RECOVERY.md)。

五项检查在随 App 打包的原生 Rust 后端 `Contents/MacOS/cfc-checks` 中执行，使用 Tokio / reqwest 与 macOS TLS 信任库。无需 Python 检测依赖、httpx、API Key 或 --live 收费调用。出口与连通探测经专用 Clash 入口进行，应用网关在检查通过前保持阻断，避免“先开放网关才能检查”的依赖循环。运行的是 checks-rs 中的 Rust 实现；Sources/vpn_check.py 仅保留调用桥接和应用环境构造，Rust 不可用或返回不完整结果时拒绝启动，没有旧检测逻辑回退。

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

网关端口保存在 Support/gateway.json，重开控制台继续使用原端口，并通过真实／有效 UID、GID、可执行文件、专用 Chrome 资料路径及代理地址核对已有受保护主进程。端口被占用时拒绝换用新端口。重开控制台仍需点击「启用系统保护」完成防火墙自检；已有受保护进程可以留在原窗口。普通 TUN 开关或手动断网／恢复不需要重开控制台。

## Dock 统一入口（0.3.2）

Dock 原有 Claude 项已原位指向 `~/Applications/Claude Gateway.app`，显示为「Claude · 受保护入口」。这个小入口只向 Clash Monitor 发送固定启动请求；控制台未运行时先打开控制台并完成系统保护授权，TUN 与代理通过检测后才启动原版 Claude。入口失败时不退回直接启动。

已有受保护 Claude 时，重复打开入口只切回同一进程；即使当前手动断网，也不会因此解除阻断。Chrome 继续使用独立资料目录、独立进程，不复用普通 Chrome。

这是 Dock 入口统一，不是系统级执行拦截。Finder、命令行、其他副本仍能直接启动原版 Claude，且这类启动不受当前网关保护。若发现这类实例，控制台拒绝将其冒认为受保护进程，需要先退出再从统一入口启动。没有修改原版 Claude 的代码、签名、标识或更新机制。

安装并替换 Dock 入口可运行 `bash install.sh --dock`。不带 `--dock` 只安装程序。Dock 替换前备份在 Support/backups/dock-*，其他图标入口及顺序保留。入口为独立的小程序，原版 Claude 运行时可能另有正常运行图标；该图标对应真实的原版进程。

## 强制限制

- 提权助手先通过 `launchctl asuser` 回到当前用户的桌面 bootstrap / audit 会话，再降权设置专用组；仅切换 UID 不足以访问该用户的登录钥匙串。启动前只读检查桌面会话及默认钥匙串已解锁、可读写，否则取消启动，避免应用无法解密或保存登录令牌。
- 降权前清空附加组，设置专用真实、有效组身份，再切回当前普通用户；应用不以 root 运行。
- 局部 PF 锚点只允许该组连接指定网关的 IPv4 回环 TCP 端口，其余 TCP/UDP（含 IPv6、DNS、QUIC、其他本地代理）阻断。
- 每次启用、启动前实际自检：网关可达，对照本地端口不可达，IPv6 与 UDP 被阻断，切回 staff / root 的尝试失败，子进程继承限制。自检失败拒绝启动。
- 用新的 Python 解释器降权和执行应用，执行确认管道及进程真实/有效组、进程状态、可执行文件共同验证启动，避免把立即退出的应用显示成保护中。
- 网关关闭或崩溃后，系统规则保留，受保护进程不能改连 Clash 7893 或其他出口。修改应用代理设置不会移除这些规则。
- 保留 Chrome / Electron 原有沙箱，没有使用 `--no-sandbox`。

## 性能与稳定性（0.5.10）

代理图校验消除共享组的重复遍历，入口元数据按文件变更自动失效。TLS 已通过后的短暂响应超时也进行有界重试，保护失败与健康过期仍按原条件阻断。实测数据、性能适用范围与复现命令见 [性能验证](docs/PERFORMANCE.md)。

## TUN 与代理检测

读取正在运行的 Clash Verge 主内核的 Unix 控制器，核对 TUN 开关、自动路由、utun 设备 UP/RUNNING、设备地址及实际路由。每轮完成后间隔 0.5 秒，单次查询最长约 1.1 秒；状态有效期 2 秒。关闭、不可确认或过期时，关闭受保护应用的现有网关连接，拒绝新连接。

网关固定转发到既有的 7893 专用 mixed listener。只读检查该 listener 固定指向代理组，运行中该组所有路径均为代理节点，不含 DIRECT、未知路径或循环；检查失败保持阻断。不读取、输出节点密码，也不写 Clash 配置。

0.5.11 使用常驻 Rust 进程经专用入口请求 Claude robots.txt，复用经过系统信任库验证的 TLS 连接，要求 HTTP 200 并完整读取有大小上限的响应。每次探测与重试仍重新验证当前代理路径。普通入口的单次请求上限为 4 秒，整轮预算由两次路径检查、两次原生进程响应上限与调度余量共同计算，为 15 秒；内置 Mihomo 保留单次 8 秒请求上限，整轮预算为 23 秒。

空闲健康结果仍有效 9 秒。只有在健康状态下已开始的这一轮检查，可以使用有上限的在途等待窗口，避免重试被旧计时器打断；检查失败或卡死不能续期。TUN、代理路径、VPN 必检明确失败及手动断网会立即取消等待窗口并阻断；0.5.12 对单独的出口查询暂时不可用按上面的有界规则处理。恢复联网仍要求连续两次新检测成功，手动断网仍需手动解除。实现、边界与测量记录见 [健康检查与恢复验证](docs/HEALTH-RECOVERY.md)。

## 保护范围

0.5.12 的独立管理员审计确认 TCP/UDP 限制通过对照测试，但 ICMP 在隔离身份中仍可通信。本版本不提供全协议、全部代发路径的无泄漏保证。实际证据、兼容性尝试与未完成边界见 [网络隔离覆盖审计](docs/NETWORK-ISOLATION-AUDIT.md)。

这是专用启动进程及继承身份子进程的 TCP/UDP 出口限制，不是所有启动方式的全系统按应用透明拦截。普通入口重新启动的应用、Cowork 虚拟机、外部浏览器、通过 macOS 系统服务代发的请求、获得额外权限或不继承身份的进程不在本版范围内。管理员关闭或修改 PF 也会改变保护。

如果要求这些路径全部覆盖，需要另行实现并签名部署相应系统网络扩展；本版不声称已具备这种能力。退出网关不会关闭正在运行的应用，但它们仍被局部防火墙限制。

## 构建与验证

```sh
SDKROOT="$(xcrun --sdk macosx --show-sdk-path)" MACOSX_DEPLOYMENT_TARGET=13.0 cargo test --locked --manifest-path checks-rs/Cargo.toml
cargo fetch --locked --manifest-path checks-rs/Cargo.toml
bash build.sh
/usr/bin/python3 -m unittest discover -s tests -v
node tests/test_checks_frontend.cjs
bash install.sh
```

检测后端使用 Rust，原生界面使用 SwiftUI / WebKit，网关与 PF 启动器保留 Python 3 / Ruby YAML 实现；当前构建目标为 Apple Silicon，SDK 默认优先使用已验证的 macOS 26.5，未安装时从 Xcode Command Line Tools 自动选择，也可通过 SDKROOT 指定与本机编译器匹配的版本。首次构建需要 Rust / Cargo、Xcode Command Line Tools、Python 3 与 Ruby，并需先运行 cargo fetch 下载依赖；build.sh 使用本地依赖缓存离线构建。安装前备份旧 App，不自动关闭用户应用或更换浏览器入口。

实际内核隔离自检使用另一组身份及另一局部锚点，结束后仅清理测试锚点，不清空全局规则。真实 Chrome 验证使用临时资料目录，不动原有窗口与登录资料。

| 文件 | 用途 |
| --- | --- |
| Sources/App.swift | 原生窗口及菜单栏 |
| checks-rs/src/ | Rust 五项必检、HTTPS 检测和结果持久化 |
| Sources/ConsoleView.swift | 控制台三个页签和持久保留的检测区域 |
| Sources/ChecksApp.swift | 内嵌检测视图及受限 WebKit 桥接 |
| Sources/guard.py | 本地网关、只读检测及启动编排 |
| Sources/firewall.py | 单次提权、局部 PF、自检及降权启动 |
| tests/test_guard.py | 网关断网、恢复、竞态及路径验证 |
| ~/Library/Application Support/ClashForClaude/applications.log | 应用启动日志 |
| ~/Library/Application Support/ClashForClaude/gateway.log | 网关阻断、失败阶段、错误码和重试结果，日志自动轮转 |
| ~/Library/Application Support/ClashForClaude/backups/ | 历次 App 备份 |

旧版本曾保存节点配置于 Support/runtime；0.3 不读取该目录，不启动其中内核。旧备份予以保留供恢复。

## 卸载

保存工作，完全退出受保护应用与控制台。确认没有专用身份进程后，管理员仅清理本 App 锚点：

```sh
sudo /sbin/pfctl -a "com.apple/clashforclaude-$(id -u)" -F rules
```

不要清空全局 PF 或关闭整个 PF。删除 `~/Applications/Clash Monitor.app` 即可；日志、旧配置和备份按需另行清理。

## 源码范围

本仓库包含应用源码、构建及安装脚本、测试与依赖锁文件。本机诊断记录、用户资料、代理配置和构建产物不进入版本控制。当前未指定开源许可证。
