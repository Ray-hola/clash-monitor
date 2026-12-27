# Clash Monitor 安装指南

适用于 Apple Silicon Mac，构建目标为 macOS 13 或更高版本。只在本机系统上做过运行检查，Santa 另有自己的系统版本要求。Clash Monitor 是独立项目，与 Anthropic、Santa 及 Clash Verge Rev 无隶属关系。

## 安装前

- 程序使用本机临时签名（ad hoc），未使用 Developer ID，未通过 Apple 公证。macOS 可能阻止打开。请保留系统安全设置，遇到拦截时可审阅同一标签的源码并按 README 在本机构建。SHA-256 用于检查下载完整性，不能证明发布者身份。
- 需要可用的 `/usr/bin/python3`（3.9 或更高版本，可通过 Xcode Command Line Tools 提供）、`/usr/bin/ruby` 和本机管理员授权。预构建包运行时无需 Cargo。
- 先安装并配置 Clash Verge Rev。启用 TUN 和自动路由，准备唯一的本机 mixed 监听入口 `127.0.0.1:7893`，固定到已有的纯代理组。所有分支均须为代理路径，包含 DIRECT、GLOBAL、循环或未知路径会阻断。应用需要读取 Verge 的运行配置并访问本机 Verge 控制套接字。仅有同端口的普通 HTTP 代理无法通过检查。
- 另行安装要保护的 Claude Desktop、Claude Code 原生程序或 Google Chrome。发布包不含这些应用、Santa、Mihomo、代理订阅或节点凭据。

## 安装与启动

1. 从 [GitHub Releases](https://github.com/Ray-hola/clash-monitor/releases) 下载同一版本的 ZIP 和 `SHA256SUMS.txt`，放在同一空目录中。在该目录运行 `shasum -a 256 -c SHA256SUMS.txt`，核对文件名和 OK 结果。
2. 解压，把文件夹中的三个应用一起复制到**当前用户**的 `~/Applications/`。在 Finder 按 ⇧⌘G 输入这个路径。保留应用名称，两个辅助入口会按此路径找主程序。升级已有版本时请先保存工作，选择方便中断连接的时间退出旧网关，再整体替换。手动复制不会自动备份，旧版请先另存。
3. 打开 **Clash Monitor**。管理员验证仅在 macOS 系统窗口进行。等待「概览」中的防火墙、TUN、代理和 VPN 必检通过。从控制台打开目标应用。已在外部启动的进程不能就地接管。
4. **Claude Gateway** 是受保护的桌面启动入口，**Clash Monitor Checks** 打开诊断页。Claude Code 可从概览的「在终端启动」使用。如需命令行入口，可在确认没有同名文件后运行下列命令。已有命令请保留。

```sh
mkdir -p "$HOME/.local/bin"
ln -s "$HOME/Applications/Clash Monitor.app/Contents/Resources/Claude Code.command" "$HOME/.local/bin/claude-guard"
"$HOME/.local/bin/claude-guard" --version
```

## 是否需要 Santa

| 需求 | Santa |
| --- | --- |
| 从专用入口启动本机已有应用，使用网关、断网保护和网络诊断 | 新用户可以先不接入 |
| 拦截匹配签名的 Claude 外部直启，包括新下载、改名和替换副本 | 需要 |
| 启动已受管的 Claude Desktop、更新后复核、桌面版下载和回滚 | 需要 |
| 在控制台自动或手动查询 Claude Desktop 和 Clash Monitor 更新 | 当前版本需要 |

**已经接入 Santa 的用户请保留安装和授权。** 关闭扩展会影响外部副本拦截和受管启动。若仅使用基础网关，从其他位置直接打开的程序可能自行联网。专用组防火墙限制 TCP 和 UDP，未完整覆盖其他协议、系统代发、解释器脚本或改签程序。

### 接入步骤

1. 在「启动保护」打开 [Santa 官方发布页](https://github.com/northpolesec/santa/releases/latest)。使用官方安装包，按其说明安装。开发机验证版本为 2026.10，未逐版验证其他版本。
2. 在「系统设置 → 通用 → 登录项与扩展 → 端点安全扩展」启用 Santa，再到「隐私与安全性 → 完全磁盘访问权限」允许 **Santa Endpoint Security Extension**。无需为本项目额外启用 Santa 网络过滤。权限说明见 [Santa 官方文档](https://northpole.dev/deployment/profile-tcc/)。
3. 保持本机 Monitor 模式。在 Clash Monitor 的「启动保护」点「接入 Santa」，确认规则核验通过。已有集中管理或冲突策略时请联系管理员，不要清空策略。

Santa 可观察整台 Mac 的进程启动，本地日志可能包含其他应用的路径和参数。匹配的启动规则对全机生效，其他账户直接打开同签名的 Claude 也可能被拒绝。仅在接受这个范围时接入。Clash Monitor 不配置云端同步。

## 升级和卸载

版本查询不会自动替换程序。已启用 Santa 时，单独删除 Clash Monitor 不会移除规则或恢复已接入的 CLI 缓存。卸载前先查阅 [仓库 README](https://github.com/Ray-hola/clash-monitor#readme) 的卸载说明，并保留对应版本源代码和恢复材料。不要清空 Santa 规则或整个系统防火墙。
