# 0.5.12 网络隔离覆盖审计

日期：2026-12-11。结论：现有版本不能承诺拦截所有可能的泄漏。当前机制的边界是继承专用身份的进程所创建的 TCP/UDP 套接字，不是完整的操作系统隔离边界。这里区分运行时快照、代码覆盖范围和未完成的实测，不将无样本或未知状态写成安全通过。

## 已核对的运行状态

- 安装版为 0.5.12 / build 21，guard.py、firewall.py、vpn_check.py 与仓库源码一致。
- 审计快照中，当前 Claude 主进程及子进程共 11 个，真实与有效组身份均为专用组。
- 同一快照可见的 5 条网络连接全部指向受保护网关，没有其他可见出口连接。这不是对全部时间、系统服务请求或非套接字通信的证明。
- 安装包使用 ad-hoc 签名，无 TeamIdentifier、Network Extension entitlement、内嵌 system extension 或 app extension。
- 本轮只读取代码签名身份数量：有效签名身份为 0，Developer ID Application 身份为 0；没有读取或输出私钥与证书持有人信息。
- 用户已执行管理员隔离审计，结果见 [内核测试记录](benchmarks/network-scope-0.5.12.json)。TCP/UDP 的 13 项在网关运行时通过，网关关闭后的 12 项通过；ICMP 的隔离组测试仍收到回包，证实该路径未被阻断。测试结束后生产锚点未变，PF 仍启用。

## 明确存在的覆盖边界

| 路径 | 当前覆盖情况 |
| --- | --- |
| 受保护身份直接创建的 IPv4/IPv6 TCP/UDP 套接字 | PF 规则设计为仅允许固定网关回环 TCP，其余阻断；现有回归和启动自检覆盖多项对照 |
| ICMP 等非 TCP/UDP 协议 | ICMP 已在独立隔离身份中实测绕过现有规则；其他非 TCP/UDP 协议未逐项验证，不能声明全部被拦截 |
| 通过系统服务、XPC 或其他身份代发的网络请求 | 代发套接字的身份不等于原调用方；当前没有归因与拦截实现 |
| 普通入口启动、未继承专用身份的实例 | 不在当前保护内；控制台拒绝将它冒认为受保护实例 |
| 管理员关闭 / 修改 PF、改变系统环境 | 0.5.12 普通模式缺少持续规则核验。0.5.13 增加[会话内持续核验](CONTINUOUS-PROTECTION.md)，无法保证对抗管理员关闭内核过滤 |
| WebRTC、系统 DNS、浏览器指纹等所有信息通道 | 不能由网关连通或 UDP 对照测试直接推导为全部无泄漏；检测页也明确将未执行 STUN 标为未实测 |

本机 `/usr/share/man/man5/pf.conf.5` 在 user/group 规则说明中明确写明：只有 TCP 和 UDP 包可以关联用户，其他协议忽略这些参数；身份来自套接字创建时的有效身份。现有 `firewall.rules()` 显式限制 `proto { tcp udp }`，没有实现其他协议的按应用隔离。

普通用户的 IPv4/IPv6 ICMP 数据报套接字均可创建。管理员审计进一步确认，使用与生产规则同样结构、不同组号与网关端口的隔离策略后，IPv4 本机回环 ICMP 仍可创建套接字、发送数据并收到回包。因此存在已验证的非 TCP/UDP 拦截缺口；本次没有向外网发送 ICMP 测试载荷。

不能直接将 PF 规则中的 TCP/UDP 限定改为所有协议来声称补齐：文档已说明其他协议忽略用户/组匹配，这种修改可能扩大规则对宿主机其他应用的影响。

## 独立内核审计

脚本：`scripts/audit-network-scope.py`。使用独立测试组、临时锚点和回环监听器，验证 TCP/UDP、IPv6、其他代理入口、身份继承、网关退出后的阻断，以及本机回环 ICMP。结束清理临时规则，并核对生产锚点未变且 PF 仍启用。它不停止当前 Claude，也不更改其生产锚点。

执行命令：

```sh
sudo /usr/bin/python3 -I scripts/audit-network-scope.py audit --uid "$(id -u)" > /private/tmp/clash-monitor-network-audit.json
```

当前状态：用户已完成执行并提供本地结果。该次审计成功验证 TCP/UDP 限制，但同时发现 ICMP 未受限，不能把整个审计标成全协议安全通过。

## 补强路线的实际验证

[进程沙箱兼容性记录](benchmarks/sandbox-compatibility-0.5.12.json)：额外 Seatbelt 沙箱在普通临时进程中只允许测试网关，拒绝其他 TCP、UDP 和 ICMP。然而严格策略阻止 Chrome 创建 ProcessSingleton Unix 监听，Chrome 以 21 退出；补充 Unix 监听许可后，网络服务与 GPU 子进程因 sandbox reinitialization 的 EPERM 失败，最终以 -5 退出。对照组保留 Chrome 原有沙箱、不添加外层策略，同样经现有网关加载页面成功、退出码 0。

因此没有将外层沙箱安装到生产应用，也没有使用 `--no-sandbox` 关闭浏览器原有沙箱。此路线无法通过当前兼容性验收。

另外只读审查了 [LuLu v4.6.0](https://github.com/objective-see/LuLu/releases/tag/v4.6.0) 的正式版代码，未下载或安装其 DMG：

- [Rule.generateKey](https://github.com/objective-see/LuLu/blob/v4.6.0/LuLu/Shared/Rule.m#L167)对 Developer ID 签名程序主要按签名标识与签发者归类。普通 Chrome 与专用资料窗口使用同一签名程序，不能直接用永久程序规则断言只影响专用窗口。临时 PID / 子树规则存在，但本项目尚未验证其启动竞态及完整子进程覆盖。
- [FilterDataProvider 的 DNS / 代发处理](https://github.com/objective-see/LuLu/blob/v4.6.0/LuLu/Extension/FilterDataProvider.m#L1400)明确处理共享 mDNSResponder 套接字，并对来源进程已退出、代发进程仍存活的流量放行。直接阻断共享解析器套接字可能牵连其他请求，不能将全局关闭 DNS 放行当成已证明不影响其他应用的修复。

LuLu 不是本次已部署或已验收的解决方案。当前没有更改生产应用、扩大 PF 规则或安装第三方系统扩展。

## 后续边界设计要求

更广覆盖需要独立设计系统级过滤、数据包过滤与请求归因，以及扩展停止时的阻断行为。Apple 的 [Network Extension 部署说明](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment)将 macOS 内容过滤与数据包过滤部署为 system extension，并说明直接分发的 Developer ID 签名要求；[配置文档](https://developer.apple.com/documentation/xcode/configuring-network-extensions)要求对应能力与 entitlement。当前 ad-hoc 安装包没有这些能力。

Apple 的 [NEFilterPacketProvider](https://developer.apple.com/documentation/networkextension/nefilterpacketprovider)提供数据包允许、阻断和延迟判断接口，但这不自动证明本项目已经解决应用归属、系统服务代发或全部信息通道。新方案必须有独立的进程 / 协议 / 生命周期验收证据，不能仅凭增加一个扩展名称就标记为全覆盖。

Apple [WWDC25 的 Network Extension 说明](https://developer.apple.com/videos/play/wwdc2025/234/)确认 NEFilterDataProvider 能接收 TCP/UDP 以外的 IP 协议，包括 ICMP。SDK 还区分 sourceAppAuditToken 和实际创建套接字进程的 sourceProcessAuditToken。这是可继续研究的原生过滤方向，但本机缺少部署签名，用户也确认没有开发者账号，不能声称该方案已安装或解决共享代发边界。

另一条方向是独立客机：把受保护应用和代理约束放入单独操作系统边界，对唯一虚拟网络出口按全部协议拒绝非网关路径，避免依赖宿主机共享服务的进程归属。此方案仍须验证 DNS、IPv6、ICMP、代理故障、网关退出和宿主机对照流量；尚未重新创建客机。用户此前取消过虚拟机方案，本次需要明确选择后才能恢复该架构。
