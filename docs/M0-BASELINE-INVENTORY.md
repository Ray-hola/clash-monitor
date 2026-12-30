# Claude Monitor 0.7.0 迁移 · M0 基线冻结与行为资产清单

> **基线版本**：`v0.6.2`（提交 `181a057`）  
> **对齐方案**：[Claude Monitor 0.7 迁移方案](CLAUDE-MONITOR-0.7-MIGRATION.md)  
> **范围说明**：本文档汇总 M0 阶段对 0.6.2 全部 **30 个核心运行时文件**（外加 `Sources/` 其余 13 个配套资源/构建文件）、**9 个 Rust `checks-rs` 源码模块**（含离线依赖约束）、**20 个构建/安装/发布/验证脚本** 及 **30 个测试文件 + 37 个 Rust 单元测试** 的只读基线审计结果。迁移过程中，任何新组件在取代旧实现前均须逐项核对本文档的不变量、兼容标识与时序常数。

---

## 目录

1. [全量模块逐一映射表（30 个运行时文件 + Rust 检测模块 + 脚本）](#1-全量模块逐一映射表30-个运行时文件--rust-检测模块--脚本)
2. [0.6.2 外部解释器与关键系统命令完整调用清单](#2-062-外部解释器与关键系统命令完整调用清单)
3. [0.7.0 必须保持兼容的硬编码名称、标识、路径、端口、套接字与锁文件清单](#3-070-必须保持兼容的硬编码名称标识路径端口套接字与锁文件清单)
4. [安全默认阻断（Fail-Closed）不变量与租约/超时常数总表](#4-安全默认阻断fail-closed不变量与租约超时常数总表)
5. [0.6.2 既有测试套件与 M0/M1/M2–M4 验收覆盖映射](#5-062-既有测试套件与-m0m1m2m4-验收覆盖映射)

---

## 1. 全量模块逐一映射表（30 个运行时文件 + Rust 检测模块 + 脚本）

> **阶段标签说明**（与 [0.7 迁移方案 §6](CLAUDE-MONITOR-0.7-MIGRATION.md) 对齐）：
> - `M1`：纯决策状态机与跨语言差异对照（离线回放 + 只读影子对照）
> - `M2`：Rust 本地监听、TCP 转发、并发准入、连接池与探测集成
> - `M2b`：内置 Mihomo 解耦、独立配置导入、可信组与受管监督
> - `M3`：系统接入、特权防火墙/连续审计、Santa、Claude 运行时/CLI 绑定、代理面板与原生控制通道
> - `M4`：统一显示名、无 Python/Ruby/CLT 依赖安装器、更新检查/受保护下载/验签/回滚与清理
> - `Keep`：保留现有原生实现（C/Swift/Rust），仅随阶段调整调用桥接、路径或展示文案

### 1.1 核心运行时文件（全部 30 个已审计文件）

| # | 0.6.2 源码文件 | 行数 | 当前职责 | 迁移阶段（审计基线 / 分步拆解） | 0.7.0 目标组件 | 关键耦合与迁移风险提示 |
| --- | --- | ---: | --- | --- | --- | --- |
| 1 | [Sources/guard.py](../Sources/guard.py) | 1837 | 本地默认阻断 TCP 网关 (`Gate`) 与中央编排器 (`Application`)：入口/TUN/健康/VPN/审计状态机、受保护进程恢复、面板/控制台 IPC | `M3`（决策 `M1` → 转发/探测 `M2` → 完整退役 `M3`） | Rust 常驻网关 (`gateway-rs`：`Gate` + 状态机) + Swift 控制面 (`ClashMonitor.app`) | 耦合 16 个同级 Python 模块；必须保住跨重启复用的已保存回环端口、半关闭 EOF、`AuditPause` 与 120s 待连接队列 |
| 2 | [Sources/firewall.py](../Sources/firewall.py) | 558 | root 特权 PF 策略装载、`launchctl asuser` 会话恢复、GID 不可逆降权、Keychain/Aqua 登录态检查、网络隔离自检与应用启动器 | `M4`（特权助手主迁移 `M3`，彻底清除 Python 依赖 `M4`） | Rust 特权防火墙与隔离助手（配合 Swift Security.framework / 授权边界） | 耦合 10 个同级 Python 模块；macOS `getgroups(2)` 须直调内核、须在 `asuser` + 降权后检査 Keychain、`status_fd` 须保持 CLOEXEC EOF 契约 |
| 3 | [Sources/firewall_watch.py](../Sources/firewall_watch.py) | 284 | 会话级 root 审计工作进程 (`serve`)：PF 三段校验、`ProcessTree` 身份与 PID 复用防护、`RecheckPS` + kqueue 退出等待、Santa/更新状态推送；及网关侧 `Receiver` | `M3`（租约/单调时钟决策 `M1` → 助手实装 `M3`） | Rust 特权 PF/进程树/kqueue 审计工作进程 (`checks-rs` 或特权助手) + 网关侧 Unix 套接字接收端 | 跨进程必须统一使用 `CLOCK_MONOTONIC`；`RecheckPS` 依赖 `CMStatus.dylib` 的微秒级整数 `born > 0`；须保持 `peer_uid == 0` 双向鉴权 |
| 4 | [Sources/managed_mihomo.py](../Sources/managed_mihomo.py) | 493 | 客户端配置导入/选择记忆、root Mihomo 监督进程 (`supervise`) 与受限 Unix 控制套接字 HTTP `Broker` | `M2b` | Rust 受管 Mihomo 监督进程 + 私有控制套接字 `Broker` + 无 Ruby 配置规范化器 | 须拆除对 `Clash Chromium.app/Contents/Resources/Mihomo` 与 `guard.py` 进程参数的硬绑定；模式切换须显式持久化而非探测文件存在 |
| 5 | [Sources/failover.py](../Sources/failover.py) | 243 | 外部专用自动组信任钉扎 (`fallback-v1.sha256`)、隔离前置验证、闭闸状态自动组修复与有界单节点延迟探测 | `M2b`（规则 `M1` → 核心 `M2b` → 原生 `--trust-current-fallback` 入口 `M4`） | Rust 网关/控制器故障转移与信任钉扎模块 + 原生 CLI/UI 登记入口 | Rust YAML/JSON 规范化与 SHA-256 摘要必须与 Ruby `YAML.safe_load` + `JSON.generate(p.sort.to_h)` 保持字节级兼容，避免破坏已有钉扎 |
| 6 | [Sources/resident.py](../Sources/resident.py) | 187 | 可重连 Unix 域套接字控制通道 (`console-v1.sock`)：附着端 (`--attach`) 与后台常驻端 (`--service`) 双向进程身份校验与有界 NDJSON 帧 | `M3` | Rust 常驻网关控制通道服务端 + Swift 控制台直连客户端（退役 Python `--attach` 桥接） | 现有 `identify()` 硬校验 Python 路径、`-IB -u guard.py` 参数与父进程 `MacOS/ClashForClaude`；切换为原生对端校验时须两端同步升级并保留 `guard.lock` 互斥 |
| 7 | [Sources/relay.py](../Sources/relay.py) | 9 | 版本化 (`API = 1`) 异步 64 KiB 分块转发协程 `transfer(read, forward)`，连接归属与准入完全留在 `Gate` | `M2` | Rust Tokio `Gate` 异步双工流转发核心（退役 `relay.py`） | 必须保留 EOF 空块通知下游关闭与 `forward` 返回假值立即中止语义，以及撤销与部分写入偏移的先后约束 |
| 8 | [Sources/vpn_check.py](../Sources/vpn_check.py) | 209 | 封装 `cfc-checks vpn`/`vpn-serve` 的 Python 异步客户端、网关级 429 `ExitBackoff`、五项必检严格校验、代理环境变量构造与轮询常量 | `M2`（校验/退避 `M1` → Rust 网关内联集成 `M2`） | Rust 网关直连 `checks-rs::vpn` / 进程池管理（退役 Python RPC 封装） | `ExitBackoff` 必须长驻网关级状态而非随 `generation` 丢失；必须保留 `*_proxy` 全量清洗与 `NO_PROXY=''` |
| 9 | [Sources/health_probe.py](../Sources/health_probe.py) | 87 | 串行化有界 stdin/stdout JSON-line 客户端，驱动 `cfc-checks health --port <port>` 并翻译为 `None` 或 `ProxyFailure` | `M3`（Rust 网关在 `M2` 使用新细分探测协议，Python 垫片留至 `M3` 随 `guard.py` 退役） | Rust 网关内联/直连 `checks-rs::health`（支持细化错误分类） | 端口 `17893` 特判 `9s` 超时（其余 `5s`，重试最小 `8s`）；仅明确超时/可重试错误允许保留连接重试 |
| 10 | [Sources/leak_monitor.py](../Sources/leak_monitor.py) | 209 | 只读异步观测器：在 `gate.permitted()` 下调度 `cfc-checks resolver-sample`、经 `native.peers` 抽检连接对端、记录单源出口 IP 变化 | `M3` | Rust 网关诊断监测模块（直调 `checks-rs::resolver` 与 `CMStatus.dylib` `cm_peers`） | 必须在 0.25s 粒度内响应 `gate.generation`/放行撤销并强杀子进程；绝不向 UI 透传未校验第三方文本 |
| 11 | [Sources/native_status.py](../Sources/native_status.py) | 89 | 纯 Python `ctypes` 封装 (`DarwinStatus`)，仅在签名 `.app/Contents/Resources` 内加载 `Contents/Frameworks/CMStatus.dylib` | `M2`（`M2` 建立 Rust/Swift FFI 绑定，Python `ctypes` 垫片在 `M3/M4` 退役） | Rust / Swift 对 `CMStatus.dylib` 的直接 FFI 绑定 | 必须严格匹配 `=6IQ` 紧凑原生结构体布局、`-2` 容量翻倍循环（`2048 -> 131072`）及 `cm_interface == 2` 严格判定 |
| 12 | [Sources/setup_checks.py](../Sources/setup_checks.py) | 168 | 首次运行诊断 (`--inspect` JSON)、Santa/Clash 控制器/三组件完整性校验与 `~/.local/bin/claude-guard` 符号链接安全创建 | `M3`（核心诊断 `M3`，移除 Ruby/Python 依赖收口 `M4`） | Swift 诊断层 / Rust 诊断助手 (`cfc-checks`) | `shortcut()` 须保持 `dir_fd + O_NOFOLLOW + fstat` 防符号链接穿越；`systemextensionsctl` 解析依赖 `LC_ALL=C` 与 Team ID `ZMCG7MLDV9` |
| 13 | [Sources/delivery.py](../Sources/delivery.py) | 155 | 仅经本机网关 `127.0.0.1:<port>` HTTPS CONNECT 隧道下载 Clash Monitor 发布包与钉扎 Santa `2026.11` 安装包，执行 `ssh-keygen -Y verify`、SHA-256、`pkgutil` 与 `spctl` 校验 | `M3`（按迁移方案 §6 纳入 `M4` 统一交付） | Rust 受保护下载与验签模块 + Swift 进度/取消回调 | 须固定 CA `/private/etc/ssl/cert.pem`、禁用 env 代理与自动重定向、仅允许单跳至 `release-assets.githubusercontent.com/github-production-release-asset/` |
| 14 | [Sources/handoff.py](../Sources/handoff.py) | 358 | 0.6.2 在线热交接更新器：验证、解包（160 MiB / 1024 条目）、`renamex_np` 三包原子互换、热加载 `relay.py`、新控制台 18s+1s 确认与失败回滚；兼管 Santa 升级调度 | `M4` | Swift 应用更新与包生命周期协调器 + Rust/原生 Mach-O 摘要核验 | 0.6.2 的 `fingerprint()` 会阻止跨语言核心热切，0.7.0 首次核心升级须走受控切换；新架构需以进程交接替代 Python `importlib` 热载 |
| 15 | [Sources/desktop_update.py](../Sources/desktop_update.py) | 555 | Claude Desktop 安全更新器与 Clash Monitor GitHub 发布查询器：仅走网关 CONNECT 隧道、强化 ZIP 解压、签名/`lipo`/`spctl` 验核与 `DesktopUpdates/{current,pending,previous}` 原子槽位轮转 | `M3`（按迁移方案 §6 纳入 `M4` 统一交付） | Rust 更新下载/解压/槽位状态机 + Swift 更新协调器 | 保留 `DesktopUpdates` 目录 fd `LOCK_EX \| LOCK_NB`、HTTP 206 强 ETag 断点续传、防降级及 APFS `cp -c` / `_swap` 原子轮转 |
| 16 | [Sources/update_checks.py](../Sources/update_checks.py) | 115 | 非阻塞定时/手动更新检查调度器 (`desktop` 与 `monitor`)：受保护态门控、单飞锁、失败退避 (`15m`/`1h`/原周期) 与代次变更作废 | `M3`（按迁移方案 §6 纳入 `M4` 统一交付） | Swift 控制面更新调度器 | 定时检查绝不触发下载、安装或回滚；读取 `../Info.plist` 校验 `CFBundleIdentifier == local.clashforclaude.app` |
| 17 | [Sources/santa_policy.py](../Sources/santa_policy.py) | 198 | 本机可选 Santa `SIGNINGID + CEL` 规则管理（14 个 Anthropic Signing ID）、防 MDM/Lockdown/高优先级规则冲突保护及 15s 后台 `Auditor`（32s 过期） | `M3` | Rust root 特权助手 (`santa_policy` 模块) | 更换调用进程二进制可能影响 macOS Endpoint Security / FDA XPC 授权；必须保留空策略库跳过 `--export` 与 `migrate=True` 兼容迁移 |
| 18 | [Sources/claude_binding.py](../Sources/claude_binding.py) | 112 | 用户可选 Guixu Claude Code 符号链接绑定与还原：零修改签名二进制，凭 `claude-code-guixu.json` 收据与 `renamex_np(RENAME_SWAP)` 原子切换与回滚 | `M3` | Swift / Rust CLI 绑定服务（调用 Darwin `renamex_np`） | 须保留原始 `readlink` 相对路径精确比对（不可 canonicalize）及 `.quixu` vs `claude-code-guixu.json` 既有拼写兼容 |
| 19 | [Sources/claude_cli.py](../Sources/claude_cli.py) | 240 | 受保护组 (`gid = 60000+uid`) Unix 套接字守护 (`code-<pid>.sock`) 与每会话工作进程：发现并 `codesign` 核验官方 Claude Code、经 `SCM_RIGHTS` 接收 3 个 stdio FD、创建 PTY/新会话并转发信号 | `M3` | 独立 Rust CLI 受保护启动器二进制（退役 Python `serve`/worker） | 必须精准复现 `getpeereid`、`LOCAL_PEERPID`、`SCM_RIGHTS` + `MSG_CTRUNC`、`TIOCSCTTY`、签名后二次 `code-start` 门控与错误脱敏 |
| 20 | [Sources/claude_published.py](../Sources/claude_published.py) | 223 | root 暂存 APFS `fclonefileat` 只读快照发布 (`/private/var/ClashMonitor-<uid>-verified-cli`) 与受保护组原子包替换 (`.clash-monitor-original` / `.clash-monitor-previous-*`) | `M3` | Rust 特权快照发布与受保护组原子替换模块 | 使用 Darwin 专有 `O_NOFOLLOW_ANY (0x20000000)`、`fclonefileat(..., 2)`、`renamex_np(..., 4)`，不可退化为普通文件复制/重命名 |
| 21 | [Sources/claude_runtime.py](../Sources/claude_runtime.py) | 213 | 降权后 Claude CLI / Desktop 签名核验（Team ID `Q6L2SF6YDW`）、反 TOCTOU 指纹、APFS 克隆暂存、`.desktop-lock` 非阻塞互斥与 `_bind_cache` 原子缓存绑定 | `M3` | Rust 运行时核验、APFS 暂存与缓存绑定模块 | 依赖 APFS `cp -c/-cRP` 保留签名/隔离扩展属性与 `renamex_np(2)` 原子目录互换；须严格校验 `DesktopUpdates/current` 受管态 |
| 22 | [Sources/claude_updates.py](../Sources/claude_updates.py) | 262 | root 后台线程 `Monitor`：监听 Desktop、受保护镜像与内置/本机 CLI 指纹变化，经 `/dev/console` + `lease` 门控后派生降权 (`uid:60000+uid`) 子进程复核或链接 | `M3` | Rust root 后台更新监测服务 + 降权工作子命令 | 绝不以 root 直接操作用户可写路径，绝不替换运行中的 Electron `Claude.app`，须保留 0.8s 稳定窗口与退出码 `10/11/12/13` 语义 |
| 23 | [Sources/proxy_panel.py](../Sources/proxy_panel.py) | 176 | Chromium `NativeMessagingHosts` 配置文件注册与单次置顶 + 受保护组内 `stdio` 原生消息桥接（4 字节本机字节序长度前缀 JSON） | `M3` | Rust Chrome Native Messaging `stdio` 二进制 + Chromium 启动器配置集成 | 校验 `chrome-extension://<id>/` 与 `gid == 60000+uid`；迁移时须移除通过 `os.environ['CFC_REQUIRE_MANAGED']='1'` 传参的隐式副作用 |
| 24 | [Sources/status.c](../Sources/status.c) | 274 | 纯只读 Darwin C ABI 快照动态库 (`CMStatus.dylib`)：封装 `sysctl`/`libproc`/`getifaddrs`/`dlsym("csops")` 提供 7 个导出函数 | `Keep` | 保留为 Darwin 只读 C ABI 快照库（`CMStatus.dylib`），供 Rust/Swift 通过 FFI/桥接头调用 | 依赖 macOS SDK 内核结构体 ABI（`kinfo_proc`/`proc_bsdinfo`/`socket_fdinfo`/`csops`），不重写以避免手写偏移漂移 |
| 25 | [Sources/App.swift](../Sources/App.swift) | 645 | SwiftUI 主应用壳 (`ClashForClaudeApp` / `GuardModel` / `AppDelegate`)：菜单栏、URL Scheme、PID 定向 `kAEReopenApplication`、`guard.py` 管道通信与失联默认阻断 | `Keep`（`M3` 切换至 Rust 控制通道，`M4` 统合显示名） | SwiftUI 控制台与菜单栏主壳 (`Claude Monitor`) | 保留驻留退出不关后台 vs 菜单明确停止并断网的语义区分；`gateway.json` 探测逻辑须兼容升级用户 |
| 26 | [Sources/ConsoleView.swift](../Sources/ConsoleView.swift) | 996 | SwiftUI 主控制台六大视图（概览、启动保护、软件更新、Claude 检测、网络连通、设置向导）与前端默认阻断按钮门控 | `Keep`（`M2b/M4` 增强代理视图与显示名，`M4` 移除 `xcode-select --install`） | SwiftUI 主控制台视图层 (`ConsoleView`) | 协议键名与状态枚举耦合后端 JSON；保留 6s 活跃窗轮询与窗口激活重检 |
| 27 | [Sources/Setup.swift](../Sources/Setup.swift) | 285 | 首次启动向导状态模型 (`SetupReport` / `SetupState` / `SetupItem`)、离线内置 Santa `.pkg` 核验与 90s 安装授权租约 | `Keep`（`M4` 替换底层 `python3`/`xcode-select`/`delivery.verify_santa` 子进程） | SwiftUI 首次启动向导（调用原生 Rust 验签与内置 Mihomo 导入向导） | `SetupReport` 仅为展示提示，绝不替代实时网关/审计/VPN 放行 |
| 28 | [Sources/ChecksApp.swift](../Sources/ChecksApp.swift) | 157 | 管理 `cfc-checks serve` 侧车进程 (`ChecksModel`) 与安全加固的 `WKWebView` 完整检测容器 (`LocalPages`/`ChecksPane`) | `Keep`（原生化检测页后移） | SwiftUI `WKWebView` 检测容器与 `cfc-checks` 侧车桥接 | 保持文件 URL 前缀隔离、2 MiB stdout 缓冲上限与 `websiteDataStore = .default()` 不随 TUN 变更清空 |
| 29 | [Sources/DockLauncher.swift](../Sources/DockLauncher.swift) | 46 | 纯 AppKit 轻量 Dock 快捷入口（`Claude Gateway.app`，或 `#if CHROMIUM_PREVIEW` 下 `Clash Chromium.app`），按精确路径打开主 App `clashforclaude://launch/<target>` | `Keep`（`M4` 对齐包路径与提示文案） | Swift AppKit 受保护 Dock 启动垫片 | 必须维持 `withApplicationAt:` 精确路径绑定，绝不直接启动 Claude 或走通用 Scheme 解析 |
| 30 | [Sources/ChecksLauncher.swift](../Sources/ChecksLauncher.swift) | 38 | 纯 AppKit 检测中心快捷入口（`Clash Monitor Checks.app`），按精确路径打开主 App `clashforclaude://checks` | `M4`（随 `M4` 统一显示名/打包策略对齐或评估去留） | Swift AppKit 检测中心启动垫片 | 同上，维持精确路径绑定与缺包默认阻断弹窗退出 |

#### 附：`Sources/` 其余配套文件（13 个资源/构建/前端文件）

| 源码路径 | 行数 | 角色说明 | 迁移阶段 | 目标组件 |
| --- | ---: | --- | --- | --- |
| [Sources/Claude Code.command](../Sources/Claude%20Code.command) | 116 | 终端用户入口脚本 (`#!/usr/bin/python3 -I`)：查询 `proxy-panel.sock` `code-status`、连接 `code-<pid>.sock`、创建 PTY 并通过 `SCM_RIGHTS` 发送 3 个 stdio FD | `M3` | 原生编译版 `claude-guard` / 终端客户端二进制（保留 `Claude Code.command` 入口路径兼容 `~/.local/bin/claude-guard`） |
| [Sources/release_signers](../Sources/release_signers) | 1 | 钉扎的发布公钥（`clash-monitor` / `clash-monitor-release` Ed25519） | `Keep` | 过渡期原样保留，供 0.6.2 与 0.7.0 验签共用 |
| [Sources/DockInstall.swift](../Sources/DockInstall.swift) | 48 | 替换 Dock 中 Claude 图标为 `Claude Gateway.app` 并备份 `com.apple.dock` `persistent-apps` | `M4` | Swift Dock 安装辅助工具（对齐 `Claude Monitor` 提示文案与固定 bundle ID） |
| [Sources/Icon.swift](../Sources/Icon.swift) | 90 | 构建期小螃蟹图标生成器 (`AppIcon.iconset`) | `Keep` | 保留（0.7.0 继续沿用小螃蟹图标） |
| `Sources/ChecksWeb/{index.html,checks.css,checks.js,targets.json}` | 707 | 完整检测页前端与 48 个编译期嵌入 HTTPS 目标 | `Keep` | 保留 WebKit 检测页资产（`targets.json` 被 `checks-rs/src/server.rs` `include_str!` 引用） |
| `Sources/ProxyPanel/{manifest.json,panel.html,panel.css,panel.js,toolbar.js}` | 248 | Clash Chromium 代理控制 MV3 浏览器扩展（含固定公钥 `key`） | `Keep` | 保留浏览器扩展资产（维持 `manifest.json['key']` 不变以固定扩展 ID） |

---

### 1.2 Rust 检测引擎（`checks-rs` 全部 9 个模块 + 离线依赖约束）

> **离线构建约束**：`checks-rs/Cargo.toml`（包名 `cfc-checks v0.5.0`）当前通过 `cargo build --release --locked --offline` 在本地离线构建。`checks-rs/Cargo.lock` 在 `aarch64-apple-darwin` 下共解析并缓存 **105 个包**（核心含 `tokio 1.50.0`、`reqwest 0.12.28 (native-tls, json)`、`hyper 1.8.1`、`native-tls 0.2.18`、`security-framework 3.7.0`、`serde 1.0.228`、`serde_json 1.0.149`、`serde_yaml 0.9.34`、`sha2 0.10.9`、`libc 0.2.183`、`socket2 0.6.3`、`ipnet 2.12.0`、`url 2.5.8` 及测试依赖 `tempfile 3.27.0`）。**注意**：未缓存 `zip`、`flate2`、`tar`、`nix`、`clap` 等 crate；且未加 `--filter-platform aarch64-apple-darwin` 的 `cargo metadata --offline` 会因非 Apple 依赖 `foreign-types v0.3.2` 失败。0.7.0 新增 `gateway-rs` 或 workspace crate 时须严格复用已缓存依赖并保持离线可构建。

| 模块路径 | 行数 | 当前职责 | 迁移阶段 | 0.7.0 目标组件 / 演进要求 |
| --- | ---: | --- | --- | --- |
| [checks-rs/src/vpn.rs](../checks-rs/src/vpn.rs) | 534 | TUN 模式 (`check_inner`) 与应用专用模式 (`scoped_check`) 五项必检、全局公网 IP / 国家码 / DoH 校验、NDJSON 持久工作进程 `vpn::run` | `Keep`（`M2b` 复用扩展） | 直接复用为 `cfc-checks::vpn` / 共享库；需关注 `global_v4()` 拒绝整个 `192.0.0.0/16` 与 `resolve_api()` 限 1..=8 条 IPv4 A 记录的既有边界 |
| [checks-rs/src/net.rs](../checks-rs/src/net.rs) | 622 | 代理固定 HTTP 客户端（禁 env/重定向）、受限系统命令 (`/sbin/route`, `/sbin/ifconfig`)、Mihomo Unix 控制器客户端、TUN/受管态校验、代理图验证与 `gateway.json` 读取 | `Keep`（`M1/M2/M2b` 复用加固） | 复用到 `gateway-rs` 共享网络层；`M2b` 须解耦 `clash-chromium-{uid}` / `CFC_REQUIRE_MANAGED`，并为 `$TMPDIR/verge-mihomo.sock` 回退补齐 UID/权限校验 |
| [checks-rs/src/health.rs](../checks-rs/src/health.rs) | 211 | 持久 NDJSON `health::run(port)` 探测工作进程（固定 `7893`/`17893`、`https://claude.ai/robots.txt`、native-tls 复用、超时重建池） | `Keep`（`M1/M2` 扩展错误分类） | 复用于 `gateway-rs`；按 0.7 方案 §2 拆分本地连接/隧道建立/TLS 超时/证书失败/HTTP 状态/响应读取/组件故障，保持非超时不误重试 |
| [checks-rs/src/exit.rs](../checks-rs/src/exit.rs) | 254 | 三源并发出口查询 (`Mullvad` / `Cloudflare (Claude)` / `IPinfo`)、即时 `unsafe` 中止、429 `Retry-After` 冷却解析与 native-tls 证书错误分类 | `Keep` | 直接复用；保留 `native-tls`/SecureTransport 错误码 (`-9807`/`-9812`) 识别，避免切换 TLS 后端导致证书失败退化为 `unavailable` |
| [checks-rs/src/listeners.rs](../checks-rs/src/listeners.rs) | 324 | macOS `kqueue (EVFILT_VNODE)` + `MetadataExt` + SHA-256 2 MiB YAML 监听器快照缓存，剥离凭据仅保留 `{port, listen, type, proxy}` | `Keep`（`M1/M2/M2b` 复用改进） | 直接复用反 TOCTOU 模式；多配置路径场景建议扩展为按 `PathBuf` 键控缓存并在读取失败时清理旧句柄 |
| [checks-rs/src/resolver.rs](../checks-rs/src/resolver.rs) | 178 | 经已核实网关端口执行 4 源只读 DNS 解析器泄漏抽样（`dns-fastly`/`dns-surfshark`/`dns-v4`/`dns-v6`），严格脱敏与去重 | `Keep`（`M2/M3` 对齐） | 直接复用；与 `net::inspect_protection()` 和 `server::DNS_KEYS` 保持同步 |
| [checks-rs/src/gateway.rs](../checks-rs/src/gateway.rs) | 189 | 侧车网关父状态门控（6s 心跳租约、500ms 回环连通探针、防旧 TUN 覆盖新阻断的 `constrain_status`） | `Keep`（`M2/M3` 对齐） | 直接复用；对齐新 Rust 网关控制状态与「Clash TUN」品牌文案 |
| [checks-rs/src/server.rs](../checks-rs/src/server.rs) | 302 | 完整检测页 NDJSON 服务端 (`serve`)：编译期嵌入 48 目标、`/dev/urandom` DNS 子域、代次取消、`Semaphore(9)`、32 并发上限与 `checks-state.json` 原子持久化 | `Keep`（`M4` 键名兼容） | 直接复用；保留 `cfc-checks-*` 缓存键兼容，注意超 1 MiB stdin 行会导致循环退出 |
| [checks-rs/src/main.rs](../checks-rs/src/main.rs) | 63 | `cfc-checks` CLI 路由 (`health` / `vpn-serve` / `serve` / `resolver-sample` / `vpn`，Tokio 3 工作线程，退出码 0/1/2) | `Keep` | 保留侧车入口或并入多二进制 Cargo workspace |

---

### 1.3 构建、安装、发布、验证与运维脚本（全部 20 个脚本）

| 脚本路径 | 行数 | 当前职责 | 迁移阶段 | 0.7.0 目标归属与调整说明 |
| --- | ---: | --- | --- | --- |
| [build.sh](../build.sh) | 99 | 编译 `cfc-checks`（离线锁版）、`CMStatus.dylib`、3 个 Swift App 包、图标与 `Info.plist`（硬编码 `0.6.2`/`48`），并在 `CFC_PUBLIC_RELEASE=1` 时剥离本地路径与 Chromium/Mihomo 变量 | `M2b / M4` | 构建脚本允许保留开发工具；`M2b` 解耦并独立打包内置 Mihomo + `gateway-rs`，`M4` 切换 `CFBundleDisplayName='Claude Monitor'` 并移除 25+ `.py` 捆绑 |
| [install.sh](../install.sh) | 47 | 调用 `build.sh`、迁移检查状态、`ditto` + `codesign --verify --deep --strict` + `renamex_np` 原子安装至 `~/Applications`、创建 `claude-guard` 链接、清理备份与可选 `--dock` | `M4` | 保留为开发者本地构建安装入口；面向终端用户的正式安装包需在无 Python/CLT 环境完成安装、快捷方式与旧备份清理 |
| [scripts/package-chromium.sh](../scripts/package-chromium.sh) | 58 | 校验并由内而外重签 `org.chromium.Chromium`、`ProxyPanel` 扩展与原型 `Mihomo` 目录，产出 `Clash Chromium.app` (`0.4.0`/`4`) | `M2b / M4` | `M2b` 将 Mihomo 打包剥离至主应用独立构建流程；本脚本仅保留为可选 Chromium 预览构建 |
| [scripts/release.py](../scripts/release.py) | 192 | 基于干净 `git archive` 执行公开构建、离线审计 `checks-rs` 许可、校验三包架构/图标/11 个必需 `.py` 资源/零本地路径泄露、可选封装 Santa Full 版与 `ssh-keygen -Y sign` | `M2b / M4` | 保留 Python 发布工具；适配多 crate 许可审计、内置 Mihomo GPLv3 §6 源码附件校验、替换 11 个 `.py` 检查项，并新增 **64 MiB ZIP / 160 MiB 解包**构建期门禁 |
| [scripts/monitor_retention.py](../scripts/monitor_retention.py) | 101 | 校验三包完整签名版本，通过 `lsof -d txt` 与 `ps` 确认无进程占用后保留 1 套可回滚备份并安全清理其余旧备份（同时被 `build.sh` 打包进 `Resources/`） | `M4` | 运行时备份清理逻辑迁入 Rust/Swift 原生更新器；保留开发发布脚本侧的包版本校验复用并同步三包/四包清单 |
| [scripts/migrate-checks-state.py](../scripts/migrate-checks-state.py) | 49 | 从旧 WebKit IndexedDB/LocalStorage 只读迁移 `cfc-checks-*` 偏好至 `checks-state.json`（不覆盖已有文件，上限 1 MiB） | `M4` | 迁入原生启动/安装一次性迁移逻辑或退役 |
| [scripts/macos-sdk.sh](../scripts/macos-sdk.sh) | 11 | 固定构建与原生测试使用的 macOS SDK（优先 `MacOSX26.5.sdk`，回退 `xcrun --show-sdk-path`） | `Keep` | 开发构建与原生测试工具链保留 |
| [scripts/audit-network-scope.py](../scripts/audit-network-scope.py) | 129 | root 隔离 PF 审计脚本（临时 GID `62000+uid`、临时锚点 `com.apple/clashforclaude-audit-<uid>-<pid>`），实证 TCP/UDP 阻断与 ICMP 绕过边界（硬编码 `0.5.12`） | `M3 / M5` | 保留为 M3/M5 隔离边界实机验收脚本，适配新防火墙助手并更新报告版本号 |
| [scripts/verify-santa.py](../scripts/verify-santa.py) | 141 | 非 root 实机 Santa 拦截验证（编译 `test-santa-exec.c` 以 `POSIX_SPAWN_START_SUSPENDED` 测试 9 组签名副本，核对 `/var/db/santa/santa.log` 4 MiB 尾部） | `M3 / M5` | 保留为 M3/M5 Santa 实机验收脚本，适配 Rust/Swift 运行时验签接口 |
| [scripts/test-santa-exec.c](../scripts/test-santa-exec.c) | 45 | 使用 `POSIX_SPAWN_START_SUSPENDED` 探测内核对副本的 `exec` 放行/拒绝判定，确保零应用代码执行 | `Keep` | 由 `verify-santa.py` 编译调用，保留 |
| [scripts/verify-claude-updates.py](../scripts/verify-claude-updates.py) | 141 | root 离线 APFS 升级演练（在 `/private/tmp/clash-update-trial-*` 验证发布、坏包拒绝、两次原子替换、备份留存与空闲零重发布） | `M3 / M5` | 保留为 M3/M5 更新链路验收脚本，适配 Rust 更新监控与链接器接口 |
| [scripts/claude-cache.py](../scripts/claude-cache.py) | 72 | 一次性迁移或回滚 Claude Desktop 托管 CLI 缓存 | `M3 / M4` | 收敛至原生运行时逻辑或保留为维护脚本 |
| [scripts/claude-directories.py](../scripts/claude-directories.py) | 313 | 用户可选 Darwin 目录 ACL 边界脚本（针对已验证 Claude 安装目录） | `M3 / M4` | 评估保留为独立运维工具或并入原生助手 |
| [scripts/claude-execution.py](../scripts/claude-execution.py) | 298 | 一次性 macOS 执行策略脚本（针对用户自有已验证 Claude 二进制） | `M3 / M4` | 评估保留为独立运维工具或并入原生助手 |
| [scripts/connect-claude.py](../scripts/connect-claude.py) | 44 | 命令行预约 Guixu Claude 绑定（写入 `claude-code-guixu.json` 待下次手动启动激活） | `M3 / M4` | 随 `claude_binding.py` 迁移提供原生等价入口 |
| [scripts/benchmark-gateway.py](../scripts/benchmark-gateway.py) | 134 | 使用合成回环夹具对比 Git 基线与工作树的网关延迟/吞吐 | `Keep` | M0/M2/M5 性能对比基准工具保留 |
| [scripts/benchmark-health.py](../scripts/benchmark-health.py) | 67 | 交替对比 `curl` 与持久原生 `cfc-checks health` 延迟 | `Keep` | 性能基准工具保留 |
| [scripts/benchmark-status.py](../scripts/benchmark-status.py) | 56 | 交替对比 `/bin/ps` CLI 与 `CMStatus.dylib` 原生快照耗时 | `Keep` | 性能基准工具保留 |
| [scripts/observe-exit.py](../scripts/observe-exit.py) | 80 | 只读观测已安装实例的出口与进程树（不改路由/代理） | `Keep` | 开发诊断观测脚本保留 |
| [scripts/observe-health.py](../scripts/observe-health.py) | 78 | 只读观测已安装网关 3 分钟健康状态（不改策略） | `Keep` | 开发诊断观测脚本保留 |

---

## 2. 0.6.2 外部解释器与关键系统命令完整调用清单

> 目标：确保 0.7.0 正式包在**没有 Python、Ruby 和 Xcode Command Line Tools 的 Mac** 上完成安装、启动、监控、更新与回滚（`build.sh`、`scripts/release.py` 及测试脚本仍可在开发机构建/测试期使用 Python）。下表穷举 0.6.2 中全部 `/usr/bin/python3`、`/usr/bin/ruby`、`/sbin/pfctl`、`/usr/sbin/lsof`、`/bin/ps` 与 `/usr/bin/osascript` 调用点。

### 2.1 `/usr/bin/python3` 调用清单

#### A. 运行时子进程调用（`Sources/`，0.7.0 正式包须全部清零）

| 文件与行号 | 调用方式与完整参数 | 权限 / 隔离选项 | 触发用途 | 退场阶段 |
| --- | --- | --- | --- | --- |
| [Sources/App.swift](../Sources/App.swift#L277) | `/usr/bin/python3 -IB -u <guard.py> --attach [--verify-isolation]`（驻留 `.app`）或 `[-B, -u, <guard.py>]`（非驻留） | `Foundation.Process`，stdin/stdout 匿名 `Pipe`，stderr=`nullDevice` | 启动控制台附着端或单进程网关 | `M3` |
| [Sources/Setup.swift](../Sources/Setup.swift#L64) | `/usr/bin/python3 -IB -c <内联脚本> <resources.path> <file.path>`（导入 `delivery.verify_santa`） | `Foundation.Process`，stdout/stderr=`nullDevice` | 离线校验捆绑的 `Installers/santa-2026.11.pkg` | `M4` |
| [Sources/Setup.swift](../Sources/Setup.swift#L76) | `/usr/bin/python3 -IB -c "import sys; sys.exit(sys.version_info < (3,9))"`（紧跟 `/usr/bin/xcode-select -p`） | `Foundation.Process`，5s 超时（30ms 轮询） | 首次向导检查本机 Python ≥ 3.9 | `M4` |
| [Sources/guard.py](../Sources/guard.py#L1234) | `/usr/bin/python3 -I <firewall.py> <action> --uid <uid> --port <port> --blocked-port <bp> [--target <t>] [--enable-santa --gateway-pid <pid> --watch-token <tok> [--verify-isolation]]` | 经 `/usr/bin/osascript` `with administrator privileges` 提权为 root 执行 | 安装 PF 规则、拉起审计/Mihomo 监督、提权启动应用 | `M3/M4` |
| [Sources/resident.py](../Sources/resident.py#L156) | `/usr/bin/python3 -IB -u <guard.py> --service [--verify-isolation]` | `Popen(start_new_session=True, close_fds=True, cwd='/', stdio=DEVNULL)` | 后台拉起独立常驻网关进程 | `M3` |
| [Sources/firewall.py](../Sources/firewall.py#L90) | `/bin/launchctl asuser <uid> /usr/bin/python3 -I <firewall.py> <action> --uid <uid> --gid <gid> --port <port>` | `child_args()`，恢复桌面会话后降权执行 `_exec`/`_probe`/`_smoke`/`_code`/`_vpn` | 在用户 Aqua/Keychain 会话与受保护组中运行受限子动作 | `M3/M4` |
| [Sources/firewall.py](../Sources/firewall.py#L189) | `/usr/bin/python3 -I -c <code> <blocked_port>` | 降权后 `subprocess.run(timeout=3)` | `probe_identity()` 验证新派生子进程继承受保护 GID 且无法直连拦截端口 | `M3/M4` |
| [Sources/firewall_watch.py](../Sources/firewall_watch.py#L231) | `/usr/bin/python3 -I <firewall_watch.py> <uid> <expected_parent_sha256> <expected_rules_sha256>` | root `Popen(stdin=channel, stdio=DEVNULL, start_new_session=True, close_fds=True)` | 启动连续 PF + 进程树 + Santa 审计守护进程 | `M3` |
| [Sources/managed_mihomo.py](../Sources/managed_mihomo.py#L469) | `/usr/bin/python3 -I <managed_mihomo.py> <uid> <owner>` | root `Popen(start_new_session=True)` | 启动受管 Mihomo 监督进程与 Unix `Broker` | `M2b` |
| [Sources/claude_cli.py](../Sources/claude_cli.py#L149) | `/usr/bin/python3 -I -B <claude_cli.py> <owner> <pid> <port>` | 受保护组 (`60000+uid`) `Popen(stdin=conn, stdout/stderr=DEVNULL)` | 为每次 `claude-guard` 连接派生隔离 CLI 启动工作进程 | `M3` |
| [Sources/claude_updates.py](../Sources/claude_updates.py#L82) | `/usr/bin/python3 -IB <claude_updates.py> desktop <app_path>` 或 `link <ver> <hash> <pub_sha256>` | 降权 `subprocess.run(user=uid, group=60000+uid, extra_groups=[gid], cwd='/', env={PATH,HOME}, DEVNULL, timeout=48)` | 以非特权受保护身份复核 Desktop 签名或原子链接 CLI 快照 | `M3` |

#### B. 运行时可执行脚本 Shebang（直接由内核/Terminal/Chromium 触发）

| 文件与行号 | Shebang | 触发方式 | 退场阶段 |
| --- | --- | --- | --- |
| [Sources/Claude Code.command](../Sources/Claude%20Code.command#L1) | `#!/usr/bin/python3 -I` | 用户命令行 (`~/.local/bin/claude-guard`) 或 `App.swift` 经 `Terminal.app` 打开 | `M3` |
| [Sources/proxy_panel.py](../Sources/proxy_panel.py#L1) | `#!/usr/bin/python3 -I` | 写入 `NativeMessagingHosts/local.clashforclaude.proxy_panel.json` 由 Clash Chromium 直接执行 | `M3` |
| [Sources/guard.py](../Sources/guard.py#L1)、[firewall.py](../Sources/firewall.py#L1)、[managed_mihomo.py](../Sources/managed_mihomo.py#L1)、[vpn_check.py](../Sources/vpn_check.py#L1) | `#!/usr/bin/python3` | 自执行脚本入口（`failover.py`、`setup_checks.py` 亦含 `__main__` CLI 入口） | `M2/M2b/M3/M4` |

#### C. 构建、安装与验证/运维脚本中的 `/usr/bin/python3`（开发/安装期）

- [build.sh](../build.sh#L12)（L12 清理旧包；L36/L53/L85 生成 3 个 App 的 `Info.plist`）
- [install.sh](../install.sh#L5)（L5 运行 `scripts/migrate-checks-state.py`；L7 `python3 -IB -` 原子安装与 `setup_checks.shortcut`；L43 `python3 -IB scripts/monitor_retention.py`）
- [scripts/package-chromium.sh](../scripts/package-chromium.sh#L43)（L43 写入 `Clash Chromium.app/Contents/Info.plist`）
- [scripts/audit-network-scope.py](../scripts/audit-network-scope.py#L56)（L56 经 `launchctl asuser` 调用 `/usr/bin/python3 -I <self> icmp --uid <uid> --gid <gid>`）
- `scripts/*.py` Shebang：`#!/usr/bin/python3 -I`（`claude-cache.py`、`claude-directories.py`、`claude-execution.py`、`connect-claude.py`、`verify-claude-updates.py`、`verify-santa.py`）、`#!/usr/bin/python3`（`audit-network-scope.py`、`benchmark-status.py`、`migrate-checks-state.py`）、`#!/usr/bin/env python3`（`benchmark-gateway.py`、`benchmark-health.py`、`observe-exit.py`、`observe-health.py`）

---

### 2.2 `/usr/bin/ruby` 调用与引用清单

| 文件与行号 | 调用形式 / 用途 | 超时与输入上限 | 迁移替换方案 |
| --- | --- | --- | --- |
| [Sources/guard.py](../Sources/guard.py#L274) | `/usr/bin/ruby -e 'require "yaml"; require "json"; c=YAML.load(STDIN.read); STDOUT.write(JSON.generate(c["listeners"] \|\| []))'` | `timeout=1s`，输入 `<= 2 MiB`，`lru_cache(maxsize=8)` | `M1/M2`：直接复用 [checks-rs/src/listeners.rs](../checks-rs/src/listeners.rs)（`serde_yaml` + `kqueue`） |
| [Sources/failover.py](../Sources/failover.py#L76) | `/usr/bin/ruby -e <YAML.safe_load(..., permitted_classes: [Symbol]) + JSON.generate(p.sort.to_h) + SHA256>` | `timeout=1s`，输入 `<= 2 MiB + 1`，`lru_cache(maxsize=4)` | `M2b`：Rust `serde_yaml` 规范化输出并验证与既有 `fallback-v1.sha256` 摘要字节一致 |
| [Sources/managed_mihomo.py](../Sources/managed_mihomo.py#L161) | `/usr/bin/ruby -ryaml -rjson -e 'STDOUT.write(JSON.generate(YAML.safe_load(File.read(ARGV.fetch(0)), [Symbol], [], true)))' <source>` | `timeout=4s`，`MAX_JSON=2 MiB` | `M2b`：Rust 离线 YAML 解析与白名单规范化导入器（须处理 YAML alias） |
| [Sources/setup_checks.py](../Sources/setup_checks.py#L109) | `os.access('/usr/bin/ruby', os.X_OK)`（非执行，外部模式预检） | 无 | `M4`：移除 Ruby 运行时依赖检查 |
| [Sources/Setup.swift](../Sources/Setup.swift#L223) | UI 文案引用：当 `SetupReport.proxy == "ruby"` 时展示「缺少系统 Ruby」引导项 | 无 | `M4`：随外部模式全面切换至 Rust YAML 解析后移除 |

---

### 2.3 `/sbin/pfctl` 调用清单

| 文件与行号 | 精确参数组合 | 超时 | 权限与用途 | 迁移阶段 |
| --- | --- | ---: | --- | --- |
| [Sources/firewall.py](../Sources/firewall.py#L40) | `-sr`、`-n -a <anchor> -f -`、`-a <anchor> -f -`、`-s info`、`-E`、`-a <anchor> -F rules` | `8s` | root 校验顶层 `anchor "com.apple/*"`（无顶层 `pass`/`block`）、语法预检、装载/清空局部锚点、必要时启用 PF | `M3/M4`（迁入特权 Rust 助手） |
| [Sources/firewall_watch.py](../Sources/firewall_watch.py#L94) | `-s info`、`-sr`、`-a com.apple/clashforclaude-<uid> -sr` | `1s` | root 连续审计（每 `0.75s`）：校验 PF 开启态、顶层规则哈希与局部锚点规则哈希 | `M3` |
| [Sources/managed_mihomo.py](../Sources/managed_mihomo.py#L283) | `-s info`、`-sr`、`-a com.apple/clashforclaude-<uid> -sr` | `2s` | root Mihomo 监督进程（每 `0.4s`）：核验 PF 策略签名，异常立即删 `generation`、写 `filter-error` 并停核 | `M2b` |
| [scripts/audit-network-scope.py](../scripts/audit-network-scope.py) | 通过导入 `firewall.pf` 执行与 `firewall.py` 相同的只读核验、临时锚点装载与 `finally` 清空 | `8s` | 独立隔离审计脚本，不修改生产锚点 | `M3/M5` |

---

### 2.4 `/usr/sbin/lsof` 调用清单

| 文件与行号 | 精确参数组合 | 超时 | 所属层级与用途 | 迁移阶段 |
| --- | --- | ---: | --- | --- |
| [Sources/managed_mihomo.py](../Sources/managed_mihomo.py#L298) | `/usr/sbin/lsof -nP -a -p <pid> -iTCP@127.0.0.1:17893 -sTCP:LISTEN -Fp` | `2s` | **运行时（root 监督）**：确认 `127.0.0.1:17893` 监听句柄确属受管 Mihomo 子进程 PID | `M2b`（可用 `libproc` / `CMStatus.dylib` 或保留受限核验） |
| [scripts/monitor_retention.py](../scripts/monitor_retention.py#L45) | `/usr/sbin/lsof -nP -a -d txt -Fn <paths...>` | `15s` | **安装/运行时更新清理**（被打包入 `Resources/`）：识别仍映射旧备份二进制的运行中进程，防止误删活跃版本 | `M4` |
| [scripts/observe-health.py](../scripts/observe-health.py#L18) & [scripts/observe-exit.py](../scripts/observe-exit.py#L16) | `/usr/sbin/lsof -t ~/Library/Application Support/ClashForClaude/guard.lock` | 无 | **开发只读观测脚本**：定位当前持有网关锁的运行 PID | `Keep` |

---

### 2.5 `/bin/ps` 调用清单

| 文件与行号 | 精确参数组合 | 超时 / 条件 | 用途 | 迁移阶段 |
| --- | --- | --- | --- | --- |
| [Sources/guard.py](../Sources/guard.py#L661) | `/bin/ps -axo pid=,comm=` | 无超时 | `running_targets()` 扫描未受保护目标进程名 | `M3` |
| [Sources/guard.py](../Sources/guard.py#L675) | `/bin/ps -axo pid=,args=` | 无超时 | `running_targets()` 匹配目标可执行文件路径/参数 | `M3` |
| [Sources/guard.py](../Sources/guard.py#L693) | `/bin/ps -axo pid=,uid=,ruid=,gid=,rgid=,comm=` | 无超时 | `protected_instances()` 枚举 `(uid, uid, 60000+uid, 60000+uid)` 受保护进程 | `M3` |
| [Sources/guard.py](../Sources/guard.py#L706) | `/bin/ps -ww -p <pid> -o args=` | 无超时 | `protected_instances()` 提取 `--proxy-server` 与 `--user-data-dir` 以恢复端口和实例映射 | `M3` |
| [Sources/guard.py](../Sources/guard.py#L1097) | `/bin/ps -p <pid> -o gid=,rgid=,stat=,comm=` | 仅当 `native is None` 回退 | `alive()` 检查受管子进程存活与组身份 | `M2/M3`（优先 `CMStatus.dylib`） |
| [Sources/firewall.py](../Sources/firewall.py#L369) | `/bin/ps -axo pid=,ppid=,gid=,rgid=` | 无超时 | `smoke_chrome()` 验证无头 Chrome 进程树全员位于受保护组 | `M3/M4` |
| [Sources/firewall.py](../Sources/firewall.py#L406) | `/bin/ps -axo gid=,rgid=` | `2s` | `selftest()` 确认隔离自检 GID (`62000+uid`) 未被占用 | `M3/M4` |
| [Sources/firewall_watch.py](../Sources/firewall_watch.py#L155) | `/bin/ps -axww -o pid=,ppid=,uid=,ruid=,gid=,rgid=,stat=,lstart=`（`LC_ALL=C`, `PATH=/usr/bin:/bin`） | `1s`；仅当 `native is None` 回退 | 进程树身份采样回退（注意无整数 `born`，无法触发 `RecheckPS` 宽容暂停） | `M3`（正式包用 `CMStatus.dylib`） |
| [Sources/resident.py](../Sources/resident.py#L55) | `/bin/ps -p <pid> -o ppid=` | `2s`；当 `role == b'--attach'` | 查询附着对端的 `ppid` 再以 `proc_pidpath` 核验其为 `MacOS/ClashForClaude` | `M3`（改用原生对端身份核验） |
| [Sources/managed_mihomo.py](../Sources/managed_mihomo.py#L264) | `/bin/ps -ww -p <pid> -o uid=,lstart=,args=` | `2s` | `gateway_identity()` 钉扎监督进程归属的 `guard.py` 身份 | `M2b` |
| [scripts/monitor_retention.py](../scripts/monitor_retention.py#L87) | `/bin/ps -axo comm=` | `5s` | 备份清理前辅助核查运行进程名 | `M4` |
| [scripts/audit-network-scope.py](../scripts/audit-network-scope.py#L72) | `/bin/ps -axo gid=,rgid=` | 无超时 | 检查临时审计 GID (`62000+uid`) 未冲突 | `M3/M5` |
| [scripts/observe-health.py](../scripts/observe-health.py#L21) & [scripts/observe-exit.py](../scripts/observe-exit.py#L17) | `/bin/ps -axo pid=,ppid=,args=` | 无超时 | 只读观测脚本列出网关与子进程 | `Keep` |

> 注：[Sources/status.c](../Sources/status.c#L216) 并不调用 `/bin/ps`，而是通过 `proc_pidpath` 与 `sysctl(KERN_PROC_PID)` 只读核验 Claude Desktop 的 `disclaimer` 助手瞬时派生的 setuid `/bin/ps` 子进程路径。

---

### 2.6 `/usr/bin/osascript` 调用清单

| 文件与行号 | 精确调用方式 | 权限与用途 | 迁移阶段 |
| --- | --- | --- | --- |
| [Sources/guard.py](../Sources/guard.py#L1247) | `/usr/bin/osascript -e 'do shell script "<shlex-quoted /usr/bin/python3 -I firewall.py ...>" with administrator privileges'` | **全仓唯一 `osascript` 调用点**。触发 macOS 管理员授权弹窗，执行 `firewall.py` 的 `prepare` / `launch` / `selftest` / `clear` 等特权操作；`upgrades.confirm` 活跃期间禁止自动授权弹窗 | `M3/M4`（迁移至原生受限特权助手授权边界） |

---

### 2.7 其他运行时依赖的系统命令速查（供无 CLT / 最小权限核对）

| 外部命令 | 调用位置 | 关键用途与备注 |
| --- | --- | --- |
| `/bin/launchctl asuser <uid> ...` | `firewall.py`、`audit-network-scope.py` | 恢复桌面用户 bootstrap 与 audit 会话（使 Electron/Chrome 可访问登录 Keychain） |
| `/sbin/ifconfig <dev>`、`/sbin/route -n get <dst>` | `checks-rs/src/net.rs`、`guard.py`（`native is None` 回退） | TUN 接口 `UP/RUNNING` + 地址与路由归属校验（0.3s/0.5s/2s） |
| `/usr/bin/xcode-select` | `Setup.swift` (`-p`)、`ConsoleView.swift` (`--install`) | 0.6.2 检查/诱导安装 CLT 以获取 Python 3.9+；**0.7.0 M4 必须彻底移除** |
| `/usr/bin/codesign` | `santa_policy.py`、`claude_cli.py`、`claude_runtime.py`、`handoff.py`、`monitor_retention.py`、`build.sh`、`install.sh`、`release.py`、`package-chromium.sh` | 严格签名验证（`--verify --strict [--deep] -R=...`）与构建期 ad-hoc 签名 |
| `/usr/bin/ssh-keygen`、`/usr/sbin/pkgutil`、`/usr/sbin/spctl` | `delivery.py`、`desktop_update.py`、`release.py` | 发布清单 Ed25519 验签（`-Y verify`）、Santa `.pkg` 安装包签名与 Gatekeeper 评估 |
| `/usr/bin/lipo`、`/bin/cp -c/-cRP` | `desktop_update.py`、`claude_runtime.py`、`verify-santa.py`、`build.sh`、`release.py`、`package-chromium.sh` | `arm64` 架构核验与 APFS 克隆（保留签名与扩展属性） |
| `/Applications/Santa.app/Contents/MacOS/santactl`、`/usr/bin/systemextensionsctl` | `santa_policy.py`、`setup_checks.py` | Santa 运行态/规则导出导入与 Endpoint Security 系统扩展状态核查 |
| `/usr/bin/open` | `handoff.py` (`-n -g` 拉起新控制台、打开 Santa `.pkg`) | 应用交接与安装器拉起 |

---

## 3. 0.7.0 必须保持兼容的硬编码名称、标识、路径、端口、套接字与锁文件清单

> 按 [0.7 迁移方案 §3](CLAUDE-MONITOR-0.7-MIGRATION.md#3-名称迁移与兼容)：**先通过 `CFBundleDisplayName` 统一用户可见名称为 `Claude Monitor`，过渡期严格保留既有磁盘包名、可执行文件名、Bundle ID、URL Schemes、支持目录、端口、套接字、锁文件与发布链命名**，确保升级不重复开网关、不断开 Dock/CLI/扩展链接、旧版更新器能识别并安全拒绝不兼容热切。

### 3.1 应用包名、可执行文件、Bundle ID、URL Schemes 与版本标识

| 类别 | 0.6.2 硬编码值 | 关联位置 | 0.7.0 兼容策略 |
| --- | --- | --- | --- |
| 主应用包 | `~/Applications/Clash Monitor.app` · 可执行文件 `ClashForClaude` · `CFBundleIdentifier = local.clashforclaude.app` · `CFBundleShortVersionString = 0.6.2` (`48`) | `build.sh`、`install.sh`、`monitor_retention.py`、`handoff.py`、`setup_checks.py`、`update_checks.py`、`DockLauncher.swift`、`ChecksLauncher.swift`、`resident.py` | **过渡期保留磁盘路径、可执行名与 Bundle ID**；仅改 `CFBundleDisplayName = Claude Monitor` |
| 完整检测入口包 | `~/Applications/Clash Monitor Checks.app` · 可执行文件 `ClashForClaudeChecks` · `CFBundleIdentifier = local.clashforclaude.checks` · 显示名 `Clash Monitor · 完整检测` | `build.sh`、`install.sh`、`monitor_retention.py`、`handoff.py`、`setup_checks.py` | 过渡期保留三包集合与版本号严格一致；显示名统一为 `Claude Monitor · 完整检测` |
| Dock 受保护入口包 | `~/Applications/Claude Gateway.app` · 可执行文件 `ClaudeGateway` · `CFBundleIdentifier = local.clashforclaude.claude-entry` · 显示名 `Claude · 受保护入口` | `build.sh`、`install.sh`、`monitor_retention.py`、`handoff.py`、`setup_checks.py`、`DockInstall.swift`、`ConsoleView.swift` | 保留职责、路径与 Bundle ID |
| 可选预览浏览器包 | `~/Applications/Clash Chromium.app` · 可执行文件 `ClashChromium` · `CFBundleIdentifier = local.clashforclaude.chromium-entry` (`0.4.0` / `4`) · 内嵌 `Contents/Helpers/Chromium.app` (`org.chromium.Chromium` / `Chromium`) | `package-chromium.sh`、`install.sh`、`guard.py`、`App.swift`、`proxy_panel.py`、`managed_mihomo.py` | 保持可选；**`M2b` 将 Mihomo 移出 `Clash Chromium.app/Contents/Resources/Mihomo`** |
| 旧版包名安装回退 | `Clash for Claude.app` → `Clash Monitor.app`；`Clash for Claude Checks.app` → `Clash Monitor Checks.app` | `install.sh` | 保留旧安装原地替换兼容 |
| 主应用 URL Schemes | `clashforclaude://checks`、`clashforclaude://launch/claude`、`clashforclaude://launch/chrome`、`clashforclaude://launch/chromium`（`CFBundleURLName = local.clashforclaude.launch`，严格拒绝 query/fragment）；检测包 `clashforclaude-checks://` (`local.clashforclaude.checks.gateway`) | `build.sh`、`App.swift`、`DockLauncher.swift`、`ChecksLauncher.swift` | **必须保留**，确保既有 Dock 图标和深链持续可用 |
| 捆绑辅助二进制/动态库 | `Contents/MacOS/cfc-checks`、`Contents/Frameworks/CMStatus.dylib` (`@rpath/CMStatus.dylib`)、`Contents/Resources/Claude Code.command`、`Contents/Resources/ChecksWeb/{index.html,checks.css,checks.js,targets.json}` | `build.sh`、`release.py`、`handoff.py`、`setup_checks.py`、`ChecksApp.swift`、`vpn_check.py`、`native_status.py` | `CMStatus.dylib`、`ChecksWeb` 与 `Claude Code.command` 路径保持兼容 |
| Chrome 原生消息主机 | `local.clashforclaude.proxy_panel` · 扩展目录 `Contents/Resources/ProxyPanel/manifest.json`（固定 RSA `key` 派生 `chrome-extension://<32字母ID>/`） | `proxy_panel.py`、`Sources/ProxyPanel/manifest.json` | 必须保留主机名与 `manifest.json['key']` |
| 第三方关联 Bundle ID 与 Team ID | **Anthropic**（Team ID `Q6L2SF6YDW`）：`com.anthropic.claudefordesktop`、`com.anthropic.claude-code` 及其余 12 个 Santa 签名 ID（`com.anthropic.claudefordesktop.helper`、`com.anthropic.claude.ios-sim`、`chrome-native-host`、`app-cu-helper`、`claude-ssh-askpass`、`permission-fixer`、`disclaimer`、`chrome_crashpad_handler`、`ShipIt`、`app_shim_loader`、`spawn-helper`、`github-mcp-server`）<br>**Santa**（Team ID `ZMCG7MLDV9`）：`com.northpolesec.santa.ctl`、`com.northpolesec.santa.daemon`、`com.apple.system_extension.endpoint_security`<br>**其他**：`io.github.clash-verge-rev.clash-verge-rev`、`com.google.Chrome`、`org.chromium.Chromium`、`com.apple.Terminal` | `santa_policy.py`、`status.c`、`claude_runtime.py`、`setup_checks.py`、`delivery.py`、`App.swift`、`ConsoleView.swift`、`DockInstall.swift` | **必须保持完全一致**（14 个 Anthropic Signing ID 在 `santa_policy.py` 与 `status.c` 双端同步） |

### 3.2 支持目录、状态文件、配置、收据与权限约定

| 路径 | 权限 / 类型 | 读写方 | 0.7.0 兼容说明 |
| --- | --- | --- | --- |
| `~/Library/Application Support/ClashForClaude` | 目录 `0o700`，非符号链接，属主 `uid` | `guard.py`、`resident.py`、`failover.py`、`desktop_update.py`、`checks-rs/src/net.rs`、`App.swift`、`ConsoleView.swift`、`install.sh` | **过渡期保留目录名与 `0o700` 不变量** |
| `…/ClashForClaude/gateway.json` | 文件（`{"version": 1, "port": <u16>}`，原子替换 `.gateway-*`） | `guard.py`、`checks-rs/src/net.rs`、`App.swift` | 保持 `version == 1` 与端口持久复用，避免重触发向导或断开既有受保护进程 |
| `…/ClashForClaude/manual-block` | 标记文件 | `guard.py` | 跨重启持久手动断网标志，绝不自动清除 |
| `…/ClashForClaude/fallback-v1.sha256` | 正好 `65` 字节（64 位小写 hex + `\n`），`0o600`，`O_NOFOLLOW` | `failover.py` | 外部模式可信自动组摘要；0.7.0 不得因升级要求用户重新登记 |
| `…/ClashForClaude/checks-state.json` | `0o600`，`<= 1 MiB`（临时文件 `.checks-state-<pid>.tmp`） | `checks-rs/src/server.rs`、`scripts/migrate-checks-state.py` | 保留 `cfc-checks-page`、`cfc-checks-theme`、`cfc-checks-results` 三个键 |
| `…/ClashForClaude/claude-code-guixu.json` | `0o600`，`<= 4096 B`（`{"version": 1, "original": {...}}`） | `claude_binding.py` | 保留 Guixu 绑定收据格式及拼写（目录 `.quixu` vs 收据 `guixu`） |
| `…/ClashForClaude/gateway.log` & `applications.log` | 日志文件（`applications.log` `0o600`） | `guard.py`、`firewall.py` | 保留日志路径便于排障与兼容既有脚本 |
| `…/ClashForClaude/DesktopUpdates/{current,pending,previous}` | 槽位目录 `0o700`（内含 `Claude.zip` `0o600` + `release.json` `<= 1024 B`，临时 `download-*`） | `desktop_update.py`、`guard.py`、`firewall.py`、`claude_runtime.py`、`setup_checks.py` | 保留槽位结构与仅存归档不留明文解压 `.app` 约定 |
| `…/ClashForClaude/backups/<YYYYmmdd-HHMMSS>-install` 与 `.handoff-*` | `0o700` 备份目录（`dock-<ISO8601>` 为 Dock 备份） | `install.sh`、`handoff.py`、`monitor_retention.py`、`DockInstall.swift` | 保留 1 套完整已签名回滚集与 `.handoff-*` 脏态防护 |
| `~/Library/Application Support/ClashChrome/Profile` | Chrome 专用配置目录 | `guard.py`、`firewall.py` | 保留路径以确保专用 Chrome 登录态与扩展不丢失 |
| `~/Library/Application Support/ClashChromium/{Profile,mihomo-profile.json,mihomo-selection.json}` | Chromium 专用配置 + 原型受管 Mihomo 配置 | `guard.py`、`managed_mihomo.py`、`proxy_panel.py` | `Profile` 保留；`M2b` 新建独立内置 Mihomo 配置与显式模式存储，并兼容平滑迁移 |
| `~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml` | 外部 Clash Verge Rev 配置文件（读取上限 `2 MiB`） | `guard.py`、`managed_mihomo.py`、`checks-rs/src/net.rs` | 外部模式保留读取；内置模式不再默认静默导入 |
| `~/Library/Application Support/Claude/claude-code` | Claude Desktop CLI 缓存（含 `.clash-monitor-original`、`.clash-monitor-previous-<24hex>`） | `claude_cli.py`、`claude_runtime.py`、`claude_published.py`、`claude_updates.py` | 保留备份与符号链接布局以支持可逆回滚 |
| `/private/var/ClashMonitor-<uid>` 与 `/private/var/ClashMonitor-<uid>-verified-cli` | root 属主隔离目录：`0:60000+uid 0o770`（内含 `Claude.app`、`desktop-code`）与 `0:0 0o755`（已发布 CLI 归档 `0o754`） | `santa_policy.py`、`claude_runtime.py`、`claude_published.py`、`claude_updates.py`、`status.c`、`firewall.py` | **直接写入 Santa CEL 规则**，须保持完全一致以免触发规则冲突 |
| `/var/run/clash-chromium-<uid>` | root 运行目录（含 `owner`、`generation`、`generation.next`、`listeners.json`、`filter-error`、`control.sock`、`mihomo`、`private/{core.sock,config.json,资产}` `nobody 0o700`） | `managed_mihomo.py`、`guard.py`、`checks-rs/src/net.rs` | `M2b` 迁移至独立受管运行目录时须与 `checks-rs/src/net.rs` 同步 |
| `~/.local/bin/claude-guard` 与 Guixu 链接族 | `~/.local/bin/claude-guard -> ~/Applications/Clash Monitor.app/Contents/Resources/Claude Code.command`；`~/.local/bin/claude -> ~/.quixu/bin/claude -> ~/.quixu/cli-packages/claude/node_modules/.bin/claude -> ../@anthropic-ai/claude-code/bin/claude.exe` | `setup_checks.py`、`install.sh`、`claude_binding.py` | 保留用户 CLI 快捷方式与可逆绑定链 |
| 目标应用系统路径 | `/Applications/Claude.app`、`~/Applications/Claude.app`、`~/Downloads/Claude.app`、`/Applications/Google Chrome.app`、`/Applications/Santa.app/Contents/MacOS/santactl`、`/var/db/santa/santa.log`、`/private/etc/ssl/cert.pem` | `guard.py`、`firewall.py`、`santa_policy.py`、`delivery.py`、`desktop_update.py`、`verify-santa.py` | 保持外部应用发现与 TLS 根证书路径一致 |

### 3.3 端口、网络边界、PF 锚点与 UID/GID 约定

| 项目 | 固定值 / 公式 | 约束与说明 |
| --- | --- | --- |
| 应用网关端口 | `127.0.0.1:<port>`（`1 <= port <= 65535`，**严禁为 `7893` 或 `17893`**） | 从 `gateway.json` 或存量受保护进程命令行恢复；占用时默认阻断，绝不随机另开端口 |
| 外部 Clash Verge 上游入口 | `127.0.0.1:7893` (`UPSTREAM_PORT` / `net::UPSTREAM`) | 仅允许唯一 `type: mixed`、`listen: 127.0.0.1` 监听器 |
| 内置受管 Mihomo 上游入口 | `127.0.0.1:17893` (`managed_mihomo.PORT` / `net::MANAGED_UPSTREAM`) | `mixed-port: 0`、`allow-lan: false`、`tun.enable: false`、`udp: false`；与外部模式互斥 |
| 隔离拦截测试端口 | `127.0.0.1:0`（临时本地监听 `blocked_port`）与 `::1:0` | 供 `firewall.py` 自检验证受保护组无法访问非网关本地端口 |
| 应用专用范围标识 | `APP_SCOPE = "app-only"`（对照 `utun\d+`） | 贯穿 `guard.py`、`vpn_check.py`、`checks-rs/src/{net.rs,vpn.rs}` |
| 合法桌面用户 UID 范围 | `500 <= uid < 2500` | `firewall.py`、`santa_policy.py`、`audit-network-scope.py`、`verify-claude-updates.py` 强制校验（`uid == 0` 拒绝） |
| 受保护专用 GID | 生产：`60000 + uid`（范围 `60000..64999`）；隔离自检/审计：`62000 + uid` | 启动前校验 `grp.getgrgid(gid)` 不存在且 `ps` 中无人使用 |
| PF 锚点名称 | 顶层要求 `anchor "com.apple/*"`（且零顶层 `pass`/`block`）；生产 `com.apple/clashforclaude-<uid>`；自检 `com.apple/clashforclaude-selftest-<uid>[-<pid>]`；审计 `com.apple/clashforclaude-audit-<uid>-<pid>` | 仅放行 `pass out quick on lo0 proto tcp from any to 127.0.0.1 port <port> group <gid> keep state`，阻断该组其余全部 TCP/UDP 出站 |

### 3.4 Unix Domain Sockets 与锁文件全集

| 路径 | 权限 | 所属模块 | 对端鉴权 / 互斥语义 |
| --- | --- | --- | --- |
| `~/Library/Application Support/ClashForClaude/console-v1.sock` | `0o600` | `resident.py` (`--service` ↔ `--attach`) | 仅在持有 `guard.lock` 下清理绑定；双向核验 `getpeereid` (`uid==self`, `gid==self`, `gid!=60000+uid`)、`LOCAL_PEERPID`、`proc_pidpath`、`KERN_PROCARGS2` 与父进程 |
| `~/Library/Application Support/ClashForClaude/proxy-panel.sock` | `0o600` | `guard.py` ↔ `proxy_panel.py` / `Claude Code.command` / `claude_cli.py` | 校验 `getpeereid uid == self`；普通组仅允许只读 `code-status`；`status`/`block`/`resume`/`code-listen`/`code-start` 强制 `gid == 60000+uid` |
| `~/Library/Application Support/ClashForClaude/code-<pid>.sock` | `0o600`（backlog 8） | `claude_cli.py` ↔ `Claude Code.command` | 核验 `uid == self`、`gid == 60000+uid`、`LOCAL_PEERPID == owner`；传输 `b'C'` + 3 个 `SCM_RIGHTS` FD |
| `/private/tmp/clash-monitor-<32hex>/audit.sock` | 父目录 `0o700`（令牌严格 32 位小写 hex） | `firewall_watch.py` (`serve` ↔ `Receiver`) | 单次会话专用；网关验 `peer_uid == 0`，审计端验 `peer_uid == uid` + `LOCAL_PEERPID == owner` + `gateway_identity`，退出删除套接字与目录 |
| `/var/run/clash-chromium-<uid>/control.sock` & `private/core.sock` | `control.sock` 用户可读，`private/` `nobody 0o700` | `managed_mihomo.py`、`guard.py`、`checks-rs/src/net.rs` | `Broker` 仅允许 `GET /configs`（脱敏 `{tun, mode}`）、`GET /proxies`、`PUT /proxies/<group>`（白名单成员，排除 `GLOBAL`，先删 `generation`） |
| `/var/run/clash-verge-service/users/<uid>/verge-mihomo.sock`（回退 `$TMPDIR/verge-mihomo.sock`） | 外部 Verge 创建 | `guard.py`、`checks-rs/src/net.rs`、`failover.py`、`setup_checks.py` | 外部模式 Clash Verge 控制器（0.7.0 须为 `$TMPDIR` 回退增加属主/权限检查） |
| `~/Library/Application Support/ClashForClaude/guard.lock` | `0o600` (`O_NOFOLLOW`) | `guard.py`、`resident.py`、`claude_binding.py` | `flock(LOCK_EX \| LOCK_NB)` 独占锁，防止新旧版本并发双开网关或篡改运行实例 |
| `/private/var/ClashMonitor-<uid>/.desktop-lock` | 目录内锁文件 | `claude_runtime.py`、`claude_updates.py` | `flock(LOCK_EX \| LOCK_NB)` 串行化 Desktop 暂存与 CLI 缓存链接 |
| `~/Library/Application Support/ClashForClaude/DesktopUpdates`（目录 fd） | 目录 `0o700` (`O_RDONLY \| O_DIRECTORY \| O_NOFOLLOW`) | `desktop_update.py` | 对目录 fd 直接加 `flock(LOCK_EX \| LOCK_NB)`（无单独锁文件） |
| `~/Library/Application Support/ClashChromium/.mihomo-selection.lock` | 锁文件 | `managed_mihomo.py` | 串行化节点选择记忆文件写入 |
| `~/Library/Application Support/ClashForClaude/backups/.handoff-*` | 临时暂存目录 | `handoff.py` | 充当更新脏态锁；残留存在时阻断后续更新直至清理 |

### 3.5 环境变量、偏好键、发布链与外部探测白名单

| 类别 | 兼容常量清单 |
| --- | --- |
| 环境变量 | `CFC_REQUIRE_MANAGED=1`（强制受管模式，0.7.0 改为显式配置持久化）、`CFC_PUBLIC_RELEASE=1`（公开构建清洗开关）、`CFC_CHROMIUM_APP`、`CFC_MIHOMO_BUNDLE`、`CARGO_ENCODED_RUSTFLAGS`（重映射 `$HOME=/build/home`、`$PWD=/build/source`）；受保护进程强制注入全部 6 个 `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`（大小写）并清空 `NO_PROXY=""` / `no_proxy=""` |
| `UserDefaults` 键（`App.swift`/`ConsoleView.swift`） | `CompatibleUpdates`、`SetupAcknowledged`、`SetupBasicOnly`、`ReleaseCheckHours`（允许值 `0`/`6`/`24`/`168`，默认 `24`）、`AutoProtectOnLaunch` |
| 检测缓存与 WebView 桥接键 | `checks-state.json` 键：`cfc-checks-page`、`cfc-checks-theme`、`cfc-checks-results`；`WKScriptMessageHandler` 通道 `cfc`；JS 回调 `window.cfcNativePage` / `window.cfcSelectPage` / `window.cfcReceive`；页面 `claude` / `coffee`；前端 logger `cfc.gateway` |
| GitHub 发布与验签链 | 仓库 `Ray-hola/clash-monitor`；压缩包 `Clash-Monitor-<ver>-macOS-arm64.zip`（及 `-Full.zip`）、根目录 `Clash-Monitor-<ver>-macOS-arm64`；清单 `SHA256SUMS.txt(.sig)` / `SHA256SUMS-Full.txt(.sig)`；根目录允许文档 `SOURCE.txt`、`INSTALL.md`、`Rust-Notices.html`、`Third-Party-Notices.txt`；签名身份 `clash-monitor`、命名空间 `clash-monitor-release`、开发签名密钥 `~/.config/clash-monitor-signing/releases` |
| Santa 钉扎与体积门禁 | `northpolesec/santa`：`SANTA_PIN = '2026.11'`、`SANTA_FILE = 'santa-2026.11.pkg'`、`SANTA_SIZE = 58524602`、`SANTA_HASH = 'c72408b27bc6d1e03ba04e1636a76b68b59be2fa462d3ff02e216caf3867bf22'`、安装器证书 Team ID `ZMCG7MLDV9`；**0.6.2 更新限制**：轻量包 `MAX_ARCHIVE = 64 MiB`，解包上限 `160 MiB` / `1024` 条目（0.7.0 打包内置 Mihomo 时须实测防越线）；Desktop 更新包上限 `768 MiB` / 解包 `2304 MiB` / `50000` 条目 |
| 允许的固定远程端点 | 健康探测 `https://claude.ai/robots.txt`；VPN 必检 `https://api.anthropic.com/`、`https://dns.google/resolve?name=api.anthropic.com&type=A`、`https://cloudflare-dns.com/dns-query?name=api.anthropic.com&type=A`；出口三源 `https://am.i.mullvad.net/json`、`https://claude.ai/cdn-cgi/trace`、`https://ipinfo.io/json`；路由探针 `1.1.1.1`、`208.67.222.222`；DNS 泄漏 4 源 `u.fastly-analytics.com/debug_resolver`、`ipv4.surfsharkdns.com/`、`dns4.browserleaks.net/`、`dns6.browserleaks.net/`；完整检测 `targets.json`（48 目标）+ `claude.com`/`claude.ai` trace；Failover `TEST_URLS`（`http(s)://www.gstatic.com/generate_204`、`https://cp.cloudflare.com/generate_204`）；下载白名单 `github.com`、`api.github.com`、`release-assets.githubusercontent.com/github-production-release-asset/*`、`api.anthropic.com/api/desktop/darwin/universal/zip/latest/redirect`、`downloads.claude.ai/releases/darwin/universal/<ver>/Claude-<40hex>.zip`；受管 DoH `https://1.1.1.1/dns-query#GLOBAL` / `https://1.1.1.1/dns-query` / `https://1.0.0.1/dns-query` |

---

## 4. 安全默认阻断（Fail-Closed）不变量与租约/超时常数总表

### 4.1 核心安全默认阻断不变量清单

| 安全域 | 不变量编号与名称 | 0.6.2 权威源码 | 精确要求与违规（失败）行为 |
| --- | --- | --- | --- |
| **网关数据面与放行门控** | `INV-01` 启动与异常默认阻断 | `guard.py`、`App.swift`、`checks-rs/src/gateway.rs` | `Gate` 启动 `ready = False`；后端退出/管道 EOF/写入失败/异常时 UI 与网关立即置 `ready=False`、`firewall=False`、`vpnReady=False`；退出 `guard.py` 不撤销 PF 规则 |
| | `INV-02` 多门合取与手动断网绝对优先 | `guard.py`、`ConsoleView.swift` | `Gate.permitted()` 要求同时满足 `ready`、`not manual`、`audit_pause is None`、`proxy_current()`、`tun_current()`、`vpn_current()`、`backend_current()`；`manual-block` 持久化且高于一切健康成功结果 |
| | `INV-03` 立即代次围栏 (`generation`) 与两连胜恢复 | `guard.py`、`relay.py`、`checks-rs/src/server.rs` | 任何阻断或路径失效立即递增 `generation`、清零 `probe_deadline`/`vpn_ok`/`vpn_context`/`good`、关闭所有活跃上下游流并丢弃旧代次在途探测；由阻断恢复必须满足出口通过 + 连续 `2` 次新代次 HTTPS 探测成功 |
| | `INV-04` 仅回环中继与端口不飘移 | `guard.py`、`checks-rs/src/net.rs`、`firewall.py` | 网关永不自行解析 DNS 或直连外网，仅连 `127.0.0.1:7893` 或 `127.0.0.1:17893`（互斥无回退）；已保存网关端口被占用、多端口分裂或 `gateway.json` 损坏时直接报错拒绝随机换端口 |
| | `INV-05` 连接前即时路由复核（零定时缓存） | `guard.py` (`admit_route`) | 每次新建上游连接前核对实时路径与 `vpn_context`，仅合并同一批正在等待的并发调用者，绝不使用跨时间缓存 |
| **配置与代理拓扑校验** | `INV-06` 全路径无直连、无环、有界深度 | `guard.py`、`checks-rs/src/net.rs`、`failover.py` | 仅接受唯一 `127.0.0.1` `mixed` 监听；递归核验全部可达组成员（不只 `.now`）及 `dialer-proxy` 链，禁止 `DIRECT`/`GLOBAL`/`PASS`/`COMPATIBLE`/`REJECT`/`REJECT-DROP`、未知类型、环路及深度 `> 32` |
| | `INV-07` 反 TOCTOU 监听快照与凭据最小化 | `guard.py`、`checks-rs/src/listeners.rs` | 常规文件 `<= 2 MiB`，读前后比对 `(dev, ino, size, mtime_ns, ctime_ns)` + `kqueue (EVFILT_VNODE)` + 全文 SHA-256；配置探测中途变动或模式翻转立即中止；缓存仅保留 `{port, listen, type, proxy}` 不留节点密码 |
| | `INV-08` 自动故障转移显式登记与隔离前提 | `failover.py` | 仅 `--trust-current-fallback` 显式写入 `0o600` 65B 摘要（拒绝覆盖已变更订阅）；仅在 `still_blocked()`、非受管模式、`global` 单监听、`GLOBAL.now` 独立且无共享引用时才允许 `PUT /proxies/<group>`；绝不向未在 `TEST_URLS` 的 URL 发延迟探测，延迟成功永不直接放行 |
| **PF 防火墙与连续进程身份审计** | `INV-09` 不可逆降权与内核组校验 | `firewall.py` | `setgroups([gid])` → `setgid(gid)` → `setuid(uid)`，直调 `libc.getgroups(2)` 确认附加组集合仅含 `{gid}`；子进程自证提权抛 `PermissionError` 且派生孙进程继承组并被 PF 阻断；在 `launchctl asuser` + 降权后核验 Aqua 会话 (`attr & 0x10`, `!(attr & 1)`) 与 Keychain 解锁 (`flags & 7 == 7`) |
| | `INV-10` PF 三段哈希与 `ProcessTree` 防 PID 复用 | `firewall.py`、`firewall_watch.py`、`status.c` | 要求 PF `Status: Enabled`、顶层含 `anchor "com.apple/*"` 且零顶层 `pass`/`block`、顶层与局部锚点规则 SHA-256 与启动基线一致；`ProcessTree` 按 `(pid, born)` 追踪后代，拒绝重复 PID、空快照、畸形行及任何 `(uid, ruid, gid, rgid)` 漂移 |
| | `INV-11` 单调时间戳与有界 `RecheckPS` 双向暂停 | `firewall_watch.py`、`guard.py`、`status.c` | `audit_sample` 强制 `checked` 在 `CLOCK_MONOTONIC` 上严格递增；`RecheckPS` 仅允许单个 `CMStatus.dylib` 确证 (`evidence == 1`) 的 setuid `/bin/ps`（双层父链匹配 `disclaimer -> Claude`）在 `0.20s` 内触发**至多 1 次**双向暂停，绝不续期任何租约、绝不重复、超时丢弃暂存数据并硬阻断 |
| **内置 Mihomo 与控制面隔离** | `INV-12` 低权限无 TUN 内核与狭义 `Broker` | `managed_mihomo.py`、`checks-rs/src/net.rs` | `mihomo` 以 `nobody`/`extra_groups=[]` 运行于 `0o700` `private/`；强制 `mode=global`、`allow-lan=false`、`tun.enable=false`、`geo-auto-update=false`、`udp=false`、禁用 `proxy/rule-providers`；每 `0.4s` 验 PF 与 `lsof` 端口归属 + `route_signature`；`generation` `>= 3s` 失效；`Broker` 限白名单端点与成员，切换前先删 `generation` |
| **VPN / 出口 / 健康 / DNS 探测** | `INV-13` 五项必检完备性与冲突脱敏 | `vpn_check.py`、`checks-rs/src/{vpn.rs,exit.rs}` | 仅当 `backend=='rust'`、设备匹配 (`app-only`/`utun\d+`)、全部 5 项 `ok==True`、`exit.state=='safe'` 且具非空公网 IP 与非 `CN`/非未知国家码时放行；任何来源 `unsafe` 或 TLS 证书错误立即中止其余请求并阻断；仅其余 4 项全过且仅出口 `unavailable` 可进入至多 2 轮宽容（不续期租约）；拒绝向探测子进程传入无关 env 密钥 |
| | `INV-14` 诊断只读且不可覆盖必检 | `leak_monitor.py`、`checks-rs/src/resolver.rs` | 仅在 `gate.permitted()` 下经已核实网关端口抽样，撤销时 0.25s 内取消并强杀；严格 schema 校验防止展示未信任远端文本；诊断结果永不放行或绕过 VPN 必检 |
| **IPC 对端鉴权与客户端隔离** | `INV-15` Unix Socket 强身份鉴权与限流 | `resident.py`、`guard.py`、`firewall_watch.py`、`claude_cli.py`、`proxy_panel.py` | 所有本地控制通道均为 `0o600` Unix 套接字并核验 `getpeereid` + `LOCAL_PEERPID`（加路径/参数/扩展源核验），限制行长与队列深度，绝不使用本地明文状态文件或未鉴权端口 |
| | `INV-16` 浏览器与 CLI 防泄漏参数及无回退执行 | `firewall.py`、`claude_cli.py`、`claude_binding.py` | 注入 `--proxy-server`、`--proxy-bypass-list=<-loopback>`、`--disable-quic`、`--force-webrtc-ip-handling-policy=disable_non_proxied_udp`（浏览器附加 `--host-resolver-rules`）；绑定模式与 `--cm-executable` 核验失败绝不回退到其他路径或未签名二进制 |
| **Santa、运行时与供应链更新** | `INV-17` 仅加性受限 Santa 规则与防冲突 | `santa_policy.py`、`setup_checks.py` | 校验 `santactl` 属主 root 无组/他写且签名匹配 `ZMCG7MLDV9`；仅允许 `Monitor` 模式且无静态规则、无 sync、无 `binary_rules`/`cdhash_rules`；仅增量导入 `SIGNINGID+CEL`（锁定 `euid` 与 root 隔离路径），绝不 `--clean` 或覆盖未知策略 |
| | `INV-18` 全链路验签、防降级、反符号链接与原子交换 | `delivery.py`、`desktop_update.py`、`handoff.py`、`claude_runtime.py`、`claude_published.py`、`claude_updates.py`、`monitor_retention.py` | 全部远程下载仅经已验网关 CONNECT 隧道 + 固定 CA `/private/etc/ssl/cert.pem` + 严格主机/路径/单跳重定向白名单；强制 `ssh-keygen`/`codesign(Q6L2SF6YDW)`/`lipo arm64`/`pkgutil(ZMCG7MLDV9)`/`spctl`；解压拒绝穿越/加密/特殊位/越界符号链接；写入均用 `O_NOFOLLOW`/`O_EXCL`/原子替换或 `renamex_np` 且异常自动回滚 |

---

### 4.2 租约、超时、轮询间隔、重试上限与 I/O 容量常数总表

> **跨进程时钟域重要提示**：0.6.2 中 `firewall_watch.py` 与 `guard.py` 对 `sample['checked']` 统一采用 `time.clock_gettime(time.CLOCK_MONOTONIC)`（避免 macOS Python 3.9 `time.monotonic()` 进程私有起点导致跨进程偏移）；单进程内部租约（`Gate`、`ExitBackoff`、`Auditor`、`Monitor`）使用进程单调时钟。0.7.0 M1 必须以**虚拟时钟**覆盖所有核心租约的 `T < 阈值`、`T == 阈值`、`T > 阈值` 及回拨/NaN/Inf 边界。

| 类别 / 模块 | 常数 / 参数名 | 0.6.2 精确值 | 语义与行为约束 |
| --- | --- | --- | --- |
| **核心网关租约 (`guard.py` / `vpn_check.py` / `firewall_watch.py` / `managed_mihomo.py`)** | `TUN_LEASE` | `2.0 s` | 外部模式 TUN 有效租约；到期立即撤销 `Gate.permitted()` |
| | `firewall_watch.LEASE` | `2.5 s` | PF 与进程树审计样本租约（`0 <= now - stamp < 2.5s`）；同时约束 `claude_updates.Monitor.lease` |
| | `firewall_watch.RECHECK_LIMIT` | `0.20 s` (`200 ms`) | `RecheckPS` 双向暂停总预算上限；超时直接 `audit_failed` 并丢弃排队数据 |
| | `firewall_watch.EXIT_WAIT_LIMIT` | `0.12 s` (`120 ms`) | 审计端 kqueue `KQ_NOTE_EXIT` 等待上限（为全量 PF+树重审预留 ~80ms） |
| | `managed_mihomo` `generation` TTL | `< 3.0 s` | 受管 Mihomo 监督心跳文件 `mtime` 有效期（`guard.py` 与 `checks-rs/src/net.rs` 双端校验） |
| | `PROXY_LEASE` | `9.0 s` | 代理健康基础有效期（`last_success`） |
| | `PROBE_CYCLE_BUDGET`（外部模式） | `15.0 s`（公式 `2*(2.0 + rpc_timeout(7893)) + 1` = `2*(2+5)+1`） | 已启动探测轮次的看门狗上限；仅保护有效重试，**绝不延长 TUN/审计/VPN 租约** |
| | `MANAGED_PROBE_CYCLE_BUDGET`（受管模式） | `23.0 s`（公式 `2*(2.0 + rpc_timeout(17893)) + 1` = `2*(2+9)+1`） | 内置 Mihomo 模式探测整轮上限 |
| | `vpn_check.LEASE` | `45.0 s` | VPN 出口安全结论有效期；重试失败绝不续期 |
| | `checks-rs/src/gateway.rs` 父状态租约 | `6.0 s` | `cfc-checks serve` 侧车对父网关心跳的新鲜度窗口 |
| **网关轮询、重试与连接池 (`guard.py` / `health_probe.py` / `vpn_check.py` / `relay.py`)** | `monitor_tun()` / `tun_probe()` | 间隔 `0.5 s`；单次外层 `1.1 s`（超时重试 1 次）；UDS `0.35 s`；`ifconfig`/`route` `0.3 s` | 外部模式 TUN 持续探活 |
| | `monitor()` 代理探测周期 | 就绪/手动 `2.0 s`；未就绪/重试 `0.5 s`；代次失效让出 `0.1 s`；恢复阈值 `good >= 2` | `ENTRY_PROBE_TIMEOUT = 2.0 s`（控制器超时最多 2 次） |
| | `health_probe.rpc_timeout(port)` | `17893` 为 `9 s`，其余 `5 s`；`retry=True` 时 `max(8, rpc_timeout)` | 串行 JSON-line RPC 单次超时；缓冲行上限 `8192 B` |
| | `vpn_check` 调度与退避 | `INTERVAL = 8.0 s`、`RETRY_INTERVAL = 1.0 s`、`MAX_ATTEMPTS = 2`、`RPC_TIMEOUT = 13.0 s`、一次性 `bounded_check = 23 s`；`monitor_vpn` 无后端/TUN 休眠 `0.5 s`、`ProxyFailure` `1.0 s` | `ExitBackoff` 429 指数退避：`strikes` 上限 `5`，`min(900, max(60 * 2^(strikes-1), retry_after))` 秒（`60s..900s`），仅该源 `verified_response` 清零 |
| | `Gate` 连接与队列上限 | `RECOVERY_WAIT = 120.0 s`（`1.0 s` 切片）、上游连接 `2 s`、`MAX_PENDING = 128`、读取块 `65536 B`、面板缓冲 `4096 B`（读超时 `2 s`）、`--service` 命令空闲断连 `20 s` | 断网排队与转发资源边界 |
| | 其他 `guard.py` 间隔 | `watch_route = 1.0 s`、`recheck_pool` 冷却 `30.0 s`、`local_code_entry` 冷却 `5.0 s`、`monitor_external_claude = 1.0 s`、`status_loop = 0.5 s`、`launch` 复查 `0.7 s`、`confirm_desktop = 5.0 s`、`prepare` 首条审计 `4 s` | 控制面调度节奏 |
| **Rust `checks-rs` 内部超时与限额** | `health.rs` 单次请求 | 受管 `8 s`；外部重试 `7 s`；外部首探 `4 s`；stdin 指令 `<= 32 B` | 仅超时重建连接池，非 200 / 超 `BODY_LIMIT (256 KiB)` 判定失败 |
| | `exit.rs` 三源出口查询 | 单源 `8 s`；HTTP 429 冷却 `1..=900 s`；错误截断 `600` 字符；响应体 `<= 256 KiB` | 任一源 `unsafe` 立即 `abort_all()` |
| | `vpn.rs` 必检引擎 | DNS 解析 `4 s`（1..=8 条 IPv4）；整轮 `12 s`；DoH/Anthropic 响应体 `<= 16 KiB`；stdin `<= 8 KiB` | `retry_exit == true` 重建客户端丢弃旧连接池 |
| | `net.rs` HTTP/命令/控制器 | 普通 `connect 2s / total 5s`、验证 `4s / 8s`、解析器 `6s / 8s`、受管 `6s / 10s`、健康 `6s / 7–8s`、连接池空闲 `30 s`；`probe()` `8s`（取体）/`6s`（弃体）；`controller()` `800 ms`（`<= 1 MiB`）；`/sbin/route` `2000 ms`、`/sbin/ifconfig` `500 ms`（stdout `<= 256 KiB`） | 代理图最大深度 `32` |
| | `resolver.rs` / `server.rs` / `gateway.rs` / `main.rs` | `resolver` 响应 `<= 32 KiB`、最多 `64` 键；`server` `Semaphore(9)`、最多 `32` 在途 ID、ID 长度 `1..=64`、stdin 行 `<= 1 MiB`、缓存 `<= 1 MiB`、`mpsc(2/8)`；`gateway` 轮询 `1 s`、TCP 探针 `500 ms`、reason `<= 256` 字符；`main vpn` stdin 超时 `2 s`（`<= 8 KiB`） | 侧车有界并发与内存保护 |
| **审计、防火墙、受管核与 Failover** | `firewall_watch.py` | 循环 `INTERVAL = 0.75 s`；`Receiver.connect` `3 s`（行 `<= 4096 B`）；`start()` 握手 `2 s`；`pfctl`/`ps` 各 `1 s`；`RecheckPS` 连续上限 `1` 次 | 错因截断 `250` 字符 |
| | `firewall.py` | `pfctl = 8 s`；`run_child = 40 s`；`can_connect = 0.5 s`；`probe_identity` 回显 `1 s` / 孙进程 `3 s` / 套接字 `0.5 s`；UDP 接收 `0.3 s`；`launch` 存活检查 `0.7 s`；`exec_status` `claude 45 s` / 浏览器 `8 s`（`<= 1200 B`）；`smoke_chrome` `0.6 s` + `25 s` + 终止 `5 s`；`selftest ps = 2 s` | 无后台轮询或租约 |
| | `managed_mihomo.py` | 监督主循环 `0.4 s`；PF 异常休眠 `0.5 s`；端口重试 `1.0 s`；启动沉降 `1.0 s`；就绪截止 `12 s`（`0.2 s` 轮询）；`ruby 4 s`、`ps/pfctl/lsof` 各 `2 s`、`SIGTERM` 等 `6 s` 后 `SIGKILL`；`CoreConnection`/`Broker` `1 s`；`MAX_JSON = 2 MiB`、`PUT` 体 `<= 4096 B`、跳数 `< 32` | 监督启动失败即杀核保持离线 |
| | `failover.py` | `ruby = 1 s`；控制器默认 `0.6 s`（响应 `<= 64 KiB`）；单节点延迟探测参数 `timeout=3500 ms` / 套接字 `4 s`；传输故障阈值 `>= 2` 条 `timeout`/`connect_or_tls` | 无租约/后台循环 |
| **控制通道、泄漏监测与原生状态** | `resident.py` | `connect()` 总等待 `10 s`（`0.08 s` 轮询，最多派生 1 次 `--service`）；`ps = 2 s`；最大会话 `4`；命令队列 `64`；行上限 `4096 B`；单客户端写缓冲驱逐阈值 `256 KiB` | 防止慢读控制台阻塞常驻网关 |
| | `leak_monitor.py` | `INTERVAL = 300 s`；`RETRY = 30 s`（连续至多 1 次重试）；`TIMEOUT = 13 s`；`PEER_INTERVAL = 5 s`（过期窗口 `15 s`）；撤销检查切片 `0.25 s`；主循环 `1 s`；DNS 展示过期宽限 `next_due + 15 s`；stdout `<= 8192 B` | 诊断过期退化为 `pending` |
| | `native_status.py` / `status.c` | 初始进程容量 `2048`，`-2` 时翻倍至上限 `131072`（最多 6 次）；`cm_peers` FD 缓冲上限 `1 MiB`；`csops` 值缓冲 `256 B` | 纯同步无超时 |
| **Santa 与 Claude 运行时 / CLI / 更新** | `santa_policy.py` | `santactl = 8 s`；`codesign = 8 s`；`Auditor` 轮询 `15 s`；样本过期阈值 `32 s` | 32s 内未刷新即 `ok=False` |
| | `claude_cli.py` | `codesign = 5 s`；`panel()` 超时 `4 s`（响应 `<= 4096 B`）；`session()` 握手 `8 s`（`Popen` 前清零）；`MAX_REQUEST = 1 MiB`；`serve()` 以 `code-listen` 存活流作为生命租约 | `code-start` 在验签完成后复核 |
| | `claude_runtime.py` / `claude_published.py` | `codesign = 20 s`；`cp -c/-cRP = 25 s`；`lookup()` 对本机 CLI 等待 `10 s`（每 `0.15 s` 轮询），其余 `0 s`；可执行快照上限 `600 MiB`，非可执行 `1 MiB` | `.desktop-lock` 非阻塞不重试 |
| | `claude_updates.py` | `INTERVAL = 1.0 s`、`SETTLE = 0.8 s`、`RETRY = (2, 5, 15, 60, 300) s`、`user_task = 48 s`、`lease` 由审计循环按 `2.5 s` 刷新 | 永不阻塞 PF 心跳 |
| **更新下载、交接、面板与 Swift UI** | `delivery.py` | 隧道连接 `25 s`；下载总截止 `300 s`；分块 `64 KiB`；`ssh-keygen = 8 s`、`pkgutil = 40 s`、`spctl = 60 s`；载荷上限：`SHA256SUMS = 1 KiB`、`.sig = 4 KiB`、Santa 发布 JSON `256 KiB`、`SANTA_SIZE = 58524602 B`、`MAX_ARCHIVE = 64 MiB` | 每读取 64 KiB 前后均回调检查网关状态 |
| | `desktop_update.py` | 整体 `TIMEOUT = 900 s`；单次连接 `25 s`；下载最多 `2` 次尝试；`lipo = 10 s`、`spctl = 15 s`、`cp -c = 20 s`；包上限 `768 MiB` / 解压 `2304 MiB` / `50000` 条目 / `Info.plist <= 2 MiB` / `release.json <= 1 KiB` | 磁盘剩余空间要求 `>= total + 2304 MiB` |
| | `update_checks.py` | 频率 `0` / `21600 s (6h)` / `86400 s (24h)` / `604800 s (168h)`；失败退避 `900 s`（第 1 次）、`3600 s`（第 2 次）、第 3 次起回原周期 | 取消不计入失败次数 |
| | `handoff.py` | `codesign = 10 s`、`open = 10 s`、`probe(transfer) = 1 s`、新控制台确认 `18 s` + 稳定观察 `1 s`；解包上限 `160 MiB` / `1024` 条目 | 任一环节超时自动 `rollback()` |
| | `setup_checks.py` / `proxy_panel.py` / `monitor_retention.py` | `systemextensionsctl = 3 s`；本地监听探针 `0.4 s`；`/configs <= 64 KiB`；`proxy_panel` 套接字 `2 s`（请求 `<= 48 KiB`、网关行 `<= 128 KiB`、stdout `<= 1 MiB`）；`monitor_retention`：`codesign 20 s`、`lsof 15 s`、`ps 5 s` | 全部有界超时 |
| | Swift UI (`App`/`ConsoleView`/`Setup`/`ChecksApp`) | 流量窗 `60 s`（采样间隔 `0.1..3.0 s`）；`kAEReopenApplication = 2 s`；向导自动重检 `6 s`（`onAppear` 过期阈值 `2 s`）；`runtimeAvailable` `5 s`（`30 ms` 轮询）；`santaRequestUntil = 90 s`；`ChecksModel` stdout 上限 `2 MiB`、剪贴板复制 `< 256 KiB` | UI 定时器不参与安全放行判定 |

---

## 5. 0.6.2 既有测试套件与 M0/M1/M2–M4 验收覆盖映射

> 0.6.2 基线共含：**25 个 Python 单元测试套件（276 个测试方法）**、**3 个集成/交接运行脚本**、**1 个 Swift 原生向导流程测试**、**1 个 Node.js 前端测试**、**37 个 Rust `checks-rs` 单元测试（含 1 个 `#[ignore]` 基准）** 以及 **3 个独立实机/隔离验收脚本**。

### 5.1 全部 30 个 `tests/` 测试文件与 M0–M4 覆盖映射

| 测试文件 | 规模（类 / 方法数） | 核心验证的安全不变量与行为 | M0 | M1（纯决策/夹具） | M2（转发/探测） | M2b（内置核） | M3（系统/IPC） | M4（安装/更新） | 对应跨语言夹具 / 迁移目标 |
| --- | --- | --- | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| [tests/test_guard.py](../tests/test_guard.py) | 10 类 / **44** | 启动闭闸、端口复用与占口拒换、受保护实例恢复、`launchctl asuser`+Keychain、PF 2 行规则、DAG 全路径无直连、配置缓存反 TOCTOU、TUN 校验、手动断网优先、待连 128/120s 上限、超时重试与 `PROBE_CYCLE_BUDGET` | ● | ● | ● | ○ | ● | ○ | `entry_validation.json`、`tun_validation.json`、`endpoint_and_recovery.json`、`firewall_rules.json`、`gate_state_machine.json` |
| [tests/test_gateway_reload.py](../tests/test_gateway_reload.py) | 1 类 / **15** | 相同配置重写保留连接与租约、`mtime` 伪造检出、读控制器中途替换二次复核、同节点换 `interface`/`server`/`dialer-proxy` 立即断开、未选中分支变 `Direct` 立即断开、不覆盖 TUN/出口失败 | ● | ● | ● | ○ | — | ○ | `route_validation.json`、`route_identity.json`、`reload_decisions.json`（`M2b` 补齐 `managed=True` 版本） |
| [tests/test_failover.py](../tests/test_failover.py) | 3 类 / **20** | `--trust-current-fallback` CLI、pin `0o600` 不可覆盖、同名换服务器拒认、规则/共享组绝不写控制器、仅闭闸修复专用选择器、不可信 `testUrl` 零探测、429 限流 vs 传输故障区分、64 并发单飞准入、延迟成功不解锁、30s 冷却 | ● | ● | ● | ● | ○ | ○ | `tests/fixtures/gateway/failover_*.json`；`M2b` 验证 Rust/Ruby pin 摘要一致性与受管模式；`M4` 验收原生登记入口 |
| [tests/test_continuous_audit.py](../tests/test_continuous_audit.py) | 2 类 / **21** | `ProcessTree` 孤儿/PID 复用/凭据篡改、跨进程 `CLOCK_MONOTONIC`、kqueue `EXIT_WAIT_LIMIT=0.12s`、禁二次 `RecheckPS` 与原进程残留拒恢复、PF 三段校验、`ExitBackoff` 429 独立退避、root 对端鉴权、双向暂停与超时丢数据、延迟过期不重开、重试换路失效 | ● | ● | ● | — | ● | — | `audit_sample_failure_and_recovery.json`、`audit_channel_eof.json`、`audit_timestamp_monotonicity.json`、`audit_ps_recheck_*.json`、`audit_stale_lease_and_retry_path_switch.json`、`exit_backoff_cooldowns.json` |
| [tests/test_vpn.py](../tests/test_vpn.py) | 4 类 / **21** | 五项报告严校验（含 `app-only`→`scope`）、`application_environment` 代理清洗、预检失败不 `Popen`、缺二进制/空检查/内外冲突脱敏关闭、无密钥经 stdin 泄露、未知不续期至多 2 轮、`unsafe` 立即关流、`VPNProbe` 同代复用与异常/取消回收 | ● | ● | ● | ● | ● | — | `vpn_report_validation.json`、`vpn_exit_recovery.json` |
| [tests/test_managed_mihomo.py](../tests/test_managed_mihomo.py) | 2 类 / **7** | `normalize()` 去控制器/禁 LAN/禁 TUN/锁 DoH/拒 `proxy-providers`、受管模式不回退 Verge、内核 `generation` 变更或 `>=3s` 过期立即撤销、须同时有 PF 审计才放行、`Broker` 分包排空与白名单转发/删 `generation` | ● | ● | ○ | ● | ○ | — | `managed_mihomo_gate.json`（`M2b` 补齐真实 Mihomo 进程与负面规范化用例） |
| [tests/test_health_probe.py](../tests/test_health_probe.py) | 1 类 / **4** | 同代次复用子进程、代次递增重启并回收旧进程、空 JSON/`status=503`/非法 JSON/`9000B` 超长行/早退均默认阻断 (`retryable=False`) 且清句柄、任务取消强杀回收 | ● | ● | ● | — | — | — | `health_probe_reply_validation.json` |
| [tests/test_resident.py](../tests/test_resident.py) | 1 类 / **2** | 实测 macOS 对端认证、控制台断连/重连不中断 TCP 流且保留同 PID/端口、伪造本地套接字客户端被拒、每连接固定转发器与共享熔断 `block()`、退出清理 `console-v1.sock` | ● | ● | ● | — | ● | — | `worker_switch_shared_kill_switch.json`、`console_detach_reconnect.json` |
| [tests/run_handoff.py](../tests/run_handoff.py) | 集成脚本 | 合成签名 `v9.9.9` 完整热交接演练：公钥钉扎、篡改清单拒绝、基线指纹拒绝、三包原子互换中段失败回滚、新控制台超时/旧客户端假确认/早断回滚、持久化确认不中断流且保 1 备份 | ● | ○ | ● | — | — | ● | `handoff_worker_lifecycle.json`；`M4` 更新/回滚验收基线 |
| [tests/run_native_handoff.py](../tests/run_native_handoff.py) | 原生集成脚本 | 编译真实 Swift 控制台与 `resident.attach`，在持续 TCP 流量下完成 `0.6.2 -> 9.9.9` 原生窗口接管，验证同 `servicePID`/同端口、`generation==0` 且零提权弹窗 | ● | — | ○ | — | ● | ● | `M3/M4` 原生 UI 与常驻核心交接验收 |
| [tests/test_delivery.py](../tests/test_delivery.py) | 2 类 / **10** | 网关 CONNECT 隧道与单跳重定向白名单、预检中止、清单版本/签名/SHA-256、Santa `.pkg` 预检失败不调 `subprocess`、ZIP 穿越拒绝、代次/授权/Santa 失配中止、`code_sessions>0` 阻断 Santa 安装、`handoff.probe` 截断拒认 | ● | ● | ○ | — | — | ● | `admission_and_lease_revocation.json` + `M4` 下载验签矩阵 |
| [tests/test_desktop_update.py](../tests/test_desktop_update.py) | 2 类 / **18** | Anthropic 重定向白名单与禁端口 `7893`/`17893`、仅留 `0o600` 归档、启动二次验签、`lipo arm64`/`spctl`/plist 版本核验、不降级更新镜像、损坏修复且保留未知文件、ZIP 穿越/符号链接/异包拒绝、HTTP 206 强 ETag 续传、健康确认轮转与失败保槽、`exec_status` 严格 EOF | ● | ○ | ○ | — | ● | ● | `M3` 进程启动契约 + `M4` Desktop 更新全链路验收 |
| [tests/test_update_checks.py](../tests/test_update_checks.py) | 2 类 / **10** | GitHub 隧道/路径/禁重定向、tag/draft/prerelease/`html_url`/超长响应校验、`404+[]` 为 `empty` vs 其他报错、频率 `0/6/24/168h`、非受保护态推迟、异常隔离不关网关、代次变更作废在途检查、退避 `(900,3600,86400)` | ● | ● | — | — | — | ● | `generation_invalidates_inflight_checks.json`、`check_protection_and_busy_gating.json`、`check_schedule_backoff_and_isolation.json` |
| [tests/test_santa.py](../tests/test_santa.py) | 1 类 / **10** | `SIGNINGID+CEL` 精确作用域与 UID 边界、幂等修复/禁覆冲突/`migrate` 迁移、root/public 目录防用户属主与符号链接、仅限 `Monitor` 无静态/同步模式、Santa 故障仅拒新 Claude 不影响他流、`Auditor` 过期拒认、Desktop 整包暂存与 APFS `_bind_cache` 可逆绑定 | ● | ● | — | — | ● | — | `santa_policy.json`、`gateway_admission.json` |
| [tests/test_claude_cli.py](../tests/test_claude_cli.py) | 2 类 / **7** | 受保护组与对端鉴权、数字 semver 排序（排除预发行）与签名核验、管道/FD/cwd/字面参数/清 `no_proxy`/注代理/退出码透传、交互 PTY 控制终端、端口失配拒 `Popen`、面板发现/监听/启动/会话计数、手动断网隔离无关流 | ● | ● | ○ | — | ● | — | `claude_cli.json`、`gateway_admission.json` |
| [tests/test_claude_binding.py](../tests/test_claude_binding.py) | 1 类 / **10** | npm 链接无递归保护、`--cm-executable` 绝对签名无回退、收据 `0o600` 预约与可逆还原、开发模式不绑定、拒覆未知文件或篡改收据、二步交换失败回滚、重发布修复、还原后不复激活、`guard.lock` 并发保护 | ● | ● | — | — | ● | — | `claude_binding.json`、`claude_cli.json` |
| [tests/test_setup_checks.py](../tests/test_setup_checks.py) | 3 类 / **12** | `claude-guard` 只读/幂等/不覆未知文件/拒符号链接或 `0o777` 目录/拒非标安装、ChecksWeb 与三包 `Info.plist` 完整校验、`systemextensionsctl` 精确 Team/多版本解析、冲突不自动修复、缺/不可信 `santactl` 不执行、先验路由再探本机端口、刷新不扰动现有会话 | ● | ● | — | — | ● | ● | `setup_checks.json` |
| [tests/test_leak_monitor.py](../tests/test_leak_monitor.py) | 2 类 / **11** | 仅放行后启动/防重叠、采样期间阻断丢结果、手动断网取消并回收采样器、诊断告警不放行不撤销、审计暂停或过期租约抑制采样、区分未知与警告、部分失败至多一次重试、单源出口变更不记 IP、过期对端不报零、手动断网跨重启持久 | ● | ● | ○ | — | ● | — | `leak_monitor_gating.json`（`M1` 状态机 + `M3` 实时监测） |
| [tests/test_native_status.py](../tests/test_native_status.py) | 2 类 / **14** | `CMStatus.dylib` 精确身份/退出码、`outside_claude` 须 Team+ID 双匹配、快照扩容、连接对端统计忽略监听、原生审计绑定精确快照拒非 `ps`、孤儿进程树与 `RecheckPS` 双层父链、`cm_interface` 地址/设备校验、TUN 超时单次重试与外层预算不可续期 | ● | ● | ● | — | ● | — | `CMStatus.dylib` Rust/Swift FFI 契约验证基准（`M2/M3` 必跑） |
| [tests/test_proxy_panel.py](../tests/test_proxy_panel.py) | 2 类 / **5** | 视图字段最小化、切换仅连固定 Clash 端点、不安全选择不触碰控制器、扩展单次置顶并保留其他偏好、面板 Unix 控制经门控且拒非受保护组 | ● | ○ | — | ○ | ● | — | `M3` 原生 Chromium 代理面板验收 |
| [tests/test_monitor_retention.py](../tests/test_monitor_retention.py) | 1 类 / **4** | 保留无关/无效/活跃包、基于 `lsof` 保留原路径运行中版本、运行路径不确定跳过清理、安装不完整不清理 | ● | — | — | — | — | ● | `M4` 安装器与回滚留存验收 |
| [tests/test_checks.py](../tests/test_checks.py) | 2 类 / **3** | 偏好只读迁移不改旧 WebKit 存储、未启用保护报可操作原因且零网络探测、暂停探测绝不绕过网关且重启保状态 | ● | — | ● | — | — | ● | `M2/M4` 侧车状态与偏好迁移验收 |
| [tests/test_checks_frontend.cjs](../tests/test_checks_frontend.cjs) | Node 单元测试 (58L) | `ChecksWeb/checks.js` 前端状态渲染与交互逻辑 | ● | — | — | — | — | ○ | `Keep`（保留 WebKit 检测页回归） |
| [tests/test_claude_runtime.py](../tests/test_claude_runtime.py) | 1 类 / **5** | 拒坏目录/组/属主/权限/链接、无策略不重定位、原子替换后重验签名、下载包保留 `Info.plist`、Desktop 复验并拒篡改替换 | ● | — | — | — | ● | — | `M3` Rust 运行时暂存模块验收 |
| [tests/test_claude_published.py](../tests/test_claude_published.py) | 1 类 / **3** | 仅链接同构建并留回滚、拒用户可写或直接可执行快照、拒绝回执须核对原因/Team/PID/路径 | ● | — | — | — | ● | — | `M3` Rust APFS 快照发布模块验收 |
| [tests/test_claude_updates.py](../tests/test_claude_updates.py) | 2 类 / **9** | 0.8s 稳定窗口与跳过未变文件、退避重试与新内容重置、Santa 失败或 PF 过期禁发布、审核中途替换不标完成、单坏包不压制他版、链接任务绝不以 root 运行、拒未知链接目标、缺已发布本机包到期默认阻断、更新异常不断现有会话 | ● | ○ | — | — | ● | — | `M3` Rust 后台更新监测验收 |
| [tests/test_claude_directories.py](../tests/test_claude_directories.py) | 1 类 / **5** | `scripts/claude-directories.py` 拒重定向/祖先符号链接、禁重命名不阻内部原子更新、拒未知 ACL/未验文件、负对照失败回滚、负探针须实测拒绝 | ● | — | — | — | ○ | — | `M3` 可选目录边界脚本回归 |
| [tests/test_claude_execution.py](../tests/test_claude_execution.py) | 1 类 / **6** | `scripts/claude-execution.py` 核验不可执行备份拒变更、未知硬链接止步、拒变更目标、拒绝写入不重试、探针失败还原属性、批次隔离 | ● | — | — | — | ○ | — | `M3` 可选执行策略脚本回归 |
| [tests/run_setup_flow.py](../tests/run_setup_flow.py) + [tests/SetupFlow.swift](../tests/SetupFlow.swift) | Swift 原生流程测试 (81L+135L) | 对接临时假网关无提权运行原生 Swift 控制台，端到端验证首次向导状态流转 | ● | — | — | — | ○ | ● | `M4` 无 Python/CLT 新机向导流程验收 |

> 注：`●` = 核心验收覆盖；`○` = 部分/辅助覆盖；`—` = 非本阶段范围。

### 5.2 Rust `checks-rs` 既有单元测试（37 个测试）覆盖映射

| Rust 模块 | 测试数 | 核心覆盖内容 | 阶段归属 |
| --- | ---: | --- | --- |
| `checks-rs/src/net.rs` | 10 | `dialer-proxy` 链校验、代理图禁直连/环/超 32 深度（含记忆化子树不绕过深度限制）、TUN 真实设备与地址校验、显式网关 CONNECT 无回退、不跟重定向、弃体亦限 256 KiB | `M0 / M1 / M2 / M2b` |
| `checks-rs/src/vpn.rs` | 6 | Cloudflare trace 公网 IP/国家码校验、DoH 公网 A 记录校验、代理环境变量精确防绕过、未知国家失败且允许非 Mullvad、禁私网/保留出口、分流默认路由校验 | `M0 / M1 / M2 / M2b` |
| `checks-rs/src/health.rs` | 5 | 单连接复用与读体、未完体超时与非 200 失败、拒非 `7893`/`17893` 端口、拒 CONNECT 407、强制 TLS 证书验证且可信连接复用 | `M0 / M1 / M2` |
| `checks-rs/src/exit.rs` | 4 | 缺数据瞬态 vs 国内/私网 `unsafe`、单源 `unsafe` 即刻中断慢源、超时分类不误判 `unsafe`、连接复用与状态码/坏体分类 | `M0 / M1 / M2` |
| `checks-rs/src/listeners.rs` | 3（含 1 `#[ignore]` 基准） | 相同重写保结果但同监听换端点立即撤销、变更失效缓存与旧结果、`benchmark_unchanged_listeners` | `M0 / M1 / M2` |
| `checks-rs/src/gateway.rs` | 3 | 全父条件 + 鲜活匹配网关门控、缺保护解释且不授权、旧 TUN 结果不覆盖新父阻断 | `M0 / M2 / M3` |
| `checks-rs/src/resolver.rs` | 3 | 冲突地区去重仍保留告警、缺失/无效/私网/未知不判净、拒选上游或无效端口 | `M0 / M2 / M3` |
| `checks-rs/src/server.rs` | 3 | DNS 探针域名格式、仅允许 48 个嵌入 HTTPS 目标、缓存仅接受自有键与有界字符串 | `M0 / M2 / M4` |

### 5.3 独立实机/隔离验收脚本映射

| 脚本 | 验证边界 | 阶段归属 |
| --- | --- | --- |
| [scripts/audit-network-scope.py](../scripts/audit-network-scope.py) | 独立临时 GID (`62000+uid`) 与临时 PF 锚点验证 TCP/UDP/IPv6/关口阻断，明确记录非 TCP/UDP（ICMP）不在 PF 组规则覆盖面内 | `M0 / M3 / M5` |
| [scripts/verify-santa.py](../scripts/verify-santa.py) | 9 组真实签名副本（含改名/原子替换）+ 正常系统二进制与回环对照，借 `POSIX_SPAWN_START_SUSPENDED` + `santa.log` 确证拦截 | `M0 / M3 / M5` |
| [scripts/verify-claude-updates.py](../scripts/verify-claude-updates.py) | 隔离 `/private/tmp` APFS 命名空间实演本机 CLI 发布、坏包拒认、连续两次签名替换、备份留存与空闲零重发布 | `M0 / M3 / M5` |

### 5.4 M0/M1 首批待固化夹具与既有测试缺口汇总

**首批共享夹具（`tests/fixtures/gateway/*.json`）**：优先从 `test_guard.py`、`test_gateway_reload.py`、`test_failover.py`、`test_continuous_audit.py`、`test_vpn.py`、`test_managed_mihomo.py`、`test_health_probe.py`、`test_delivery.py`、`test_update_checks.py`、`test_resident.py` 抽取纯输入-决策时间线，供 `tests/compare_gateway.py` 并排验证 Python 与 `gateway-rs` 实现零差异。

**已识别的 0.6.2 基线测试缺口（需在 M1–M5 补齐）**：
1. **虚拟时钟精确边界缺失**：`LEASE (2.5s)`、`RECHECK_LIMIT (0.20s)`、`PROXY_LEASE (9s)`、`TUN_LEASE (2s)`、`vpn_check.LEASE (45s)`、`recheck_pool (30s)` 与 `generation (3s)` 均缺少 `<`、`==`、`>` 及未来/NaN/Inf 时间戳精确边界断言；`RecheckPS` 暂停期间仅测了代理健康过期，未覆盖 TUN/VPN/受管核同期过期。
2. **内置 Mihomo 模式 (`managed=True`) 覆盖不足**：`test_gateway_reload.py` 与 `test_failover.py` 均将 `managed_mihomo.selected` 置为 `False`；`test_managed_mihomo.py` 尚未覆盖 `normalize()` 全量负面用例、`read_private()` 文件安全校验、真实 Mihomo 进程启动/异常退出/端口占用与 DNS/默认路由对照观测（须在 `M2b` 实机补齐）。
3. **数据面压测与撤销字节核算缺口**：现有 `GatewayTests` 多用轻量本地回显流，尚未验证真实 HTTP CONNECT/TLS 隧道、慢消费者背压、部分写入偏移及「撤销后新增应用写入为 0 vs 此前在途内核数据」的分离统计（须在 `M2` 补齐）。
4. **控制通道与并发边界缺口**：`test_resident.py` 未覆盖 4 并发控制台上限、`>4096 B` 超长行与 `>256 KiB` 慢写驱逐；`test_failover.py` 的 `test_watch_revokes_live_stream_and_manual_block_never_restores` 实际未置 `manual=True`；`test_health_probe.py` 未覆盖 `retryable=True` 结构化超时与精确 8192B 阈值。
5. **发布/解压尺寸门禁缺口**：`scripts/release.py` 未自动拦截超 `64 MiB` ZIP 或超 `160 MiB` / `1024` 条目解包风险；`test_delivery.py` 亦未直接测试 64 MiB/160 MiB 边界与 `S_IFLNK` 拒绝（`M2b/M4` 打包内置 Mihomo 前必须补齐）。
6. **真实特权与系统边界隔离**：单元测试中 `pfctl`/`santactl`/`codesign`/`spctl`/`lipo`/`launchctl`/root 属主目录均以 mock 替代，必须继续由 `M3/M5` 实机/隔离脚本（`audit-network-scope.py`、`verify-santa.py`、`verify-claude-updates.py` 与双机升级演练）兜底验收。
