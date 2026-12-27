import AppKit
import Foundation

// These results are presentation hints only. Admission always uses the live gateway.
struct SetupReport: Decodable, Equatable {
    let proxy: String
    let managed: Bool
    let cli: String
    let santa: String
    let enrolled: Bool
    let desktopManaged: Bool
    let checks: Bool
}

struct SetupItem: Identifiable {
    enum Action { case tools, download, openVerge, sample, endpoint, access, enroll, authorize, resume, guide }
    let id: String
    let title: String
    let detail: String
    let action: Action?
    init(_ id: String, _ title: String, _ detail: String, _ action: Action? = nil) {
        self.id = id
        self.title = title
        self.detail = detail
        self.action = action
    }
}

struct SetupState {
    var runtime: Bool?
    var report: SetupReport?
    var checking = false
    var failed = false
    var shown = false
    var deferred = false
    var basic = false
    var lastChecked: Date?
    var authorizationError = ""
    var activeEnrollment = false

    // Don't launch the system Python stub before checking for Command Line Tools.
    static func runtimeAvailable() -> Bool {
        for (file, args) in [("/usr/bin/xcode-select", ["-p"]),
                             ("/usr/bin/python3", ["-IB", "-c", "import sys; sys.exit(sys.version_info < (3,9))"])] {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: file)
            p.arguments = args
            p.standardOutput = FileHandle.nullDevice
            p.standardError = FileHandle.nullDevice
            do { try p.run() } catch { return false }
            let deadline = ProcessInfo.processInfo.systemUptime + 5
            while p.isRunning && ProcessInfo.processInfo.systemUptime < deadline { Thread.sleep(forTimeInterval: 0.03) }
            if p.isRunning { p.terminate(); return false }
            if p.terminationStatus != 0 { return false }
        }
        return true
    }
}

@MainActor
extension GuardModel {
    var requiresSanta: Bool {
        santaEnabled || setup.report?.enrolled == true || setup.report?.desktopManaged == true
    }

    var needsSantaSetup: Bool {
        (!santaOK || setup.report?.santa != "ready") && (!setup.basic || requiresSanta)
    }

    var setupComplete: Bool {
        setup.report != nil && !setup.checking && !authorizing && !setup.activeEnrollment &&
        !fatal && ready && firewall && tun && vpnReady && !manual && setupItems.pending.isEmpty
    }

    // A positive report never substitutes for the privileged audit or the VPN checks.
    var setupItems: (pending: [SetupItem], passed: [String]) {
        var todo = [SetupItem]()
        var done = [String]()
        if setup.runtime == false {
            return ([SetupItem("python", "安装命令行工具", "网关需要系统 Python 3.9 或更高版本。安装完成后回到这里继续。", .tools)], [])
        }
        guard setup.runtime == true else { return ([], []) }
        done.append("系统 Python")
        if fatal {
            return ([SetupItem("fatal", "网关未启动", reason)], done)
        }
        guard let report = setup.report else {
            if setup.failed { todo.append(SetupItem("error", "未能完成检查", "稍后重新检测。现有保护设置保持不变。")) }
            return (todo, done)
        }
        if report.checks { done.append("检测组件和辅助入口") }
        else { todo.append(SetupItem("checks", "组件缺失或版本不一致", "请从同一版本的安装包重新安装三个应用。", .guide)) }

        let internalProxy = managed || report.managed
        let portName = internalProxy ? "内置代理" : "7893 专用入口"
        if report.proxy == "controller" {
            if internalProxy {
                todo.append(SetupItem("controller", "等待内置 Mihomo", "启用系统保护后自动检查内置代理。"))
            } else {
                todo.append(SetupItem("controller", "连接 Clash Verge Rev", "尚未连接到本机控制服务。打开应用，确认代理内核正在运行。", .openVerge))
            }
        } else {
            done.append(internalProxy ? "内置控制器" : "Clash Verge Rev")
            if tun { done.append(internalProxy ? "应用隔离" : "TUN 与自动路由") }
            else {
                todo.append(SetupItem("tun", internalProxy ? "检查应用隔离" : "开启 TUN 和自动路由",
                                      tunReason, internalProxy ? nil : .openVerge))
            }
            switch report.proxy {
            case "ok": done.append(portName)
            case "config":
                todo.append(SetupItem("config", "检查代理配置文件", internalProxy ? "未能读取内置代理的运行配置。" :
                    "未找到 Clash Verge 运行配置或当前用户没有读取权限。请核对配置和访问权限。", internalProxy ? nil : .openVerge))
            case "ruby":
                todo.append(SetupItem("ruby", "缺少系统 Ruby", "读取 Clash 配置需要 /usr/bin/ruby。请检查 macOS 运行环境。", .guide))
            case "listener":
                todo.append(SetupItem("listener", portName + "未监听", "已验证配置，但无法连接本机端口。请检查内核是否已加载配置。", internalProxy ? nil : .openVerge))
            default:
                todo.append(SetupItem("route", "核对" + portName, internalProxy ? "未能确认内置代理路径。" :
                    "使用 127.0.0.1:7893 的唯一 mixed 入口，固定到不含 DIRECT 的纯代理组。复制后请替换示例组名。", internalProxy ? nil : .sample))
            }
        }

        if report.cli == "ok" { done.append("claude-guard") }
        else if report.cli == "location" {
            todo.append(SetupItem("location", "确认应用位置", "请将三个应用一起放进当前用户的 ~/Applications，再从那里打开。", .guide))
        } else {
            todo.append(SetupItem("cli", "检查终端快捷入口", "未覆盖已有命令或异常目录。仍可从概览启动 Claude Code。", .guide))
        }

        let checkingRules = setup.activeEnrollment || (santaEnabled && !santaOK && santaDetail.contains("等待核验"))
        if needsSantaSetup {
            switch report.santa {
            case "missing":
                let note = ["downloading", "prepared", "failed"].contains(santaUpdate.phase) ? santaUpdate.detail :
                    "启用系统保护后可验证并打开官方安装包。Santa 可观察全机程序启动，需你在系统窗口确认安装。"
                todo.append(SetupItem("santa", "安装 Santa", note, .download))
            case "untrusted":
                todo.append(SetupItem("signature", "未能验证 Santa", "安装路径、所有者或官方签名异常。请核对官方安装包。", .download))
            case "extension":
                done.append("Santa 签名")
                todo.append(SetupItem("extension", "启用 Santa 端点安全扩展", "在「登录项与扩展」中开启 Santa，并完成系统验证。", .endpoint))
            case "service", "unknown":
                done.append("Santa 签名")
                let active = report.santa == "service"
                if active { done.append("端点安全扩展") }
                todo.append(SetupItem("service", active ? "复查完全磁盘访问与服务" : "检查 Santa 扩展和服务",
                    active ? "服务尚未响应。请确认已允许 Santa Endpoint Security Extension，若刚授权，请稍等片刻。" :
                    "未确认扩展状态。先检查端点安全扩展，再检查 Santa 的完全磁盘访问权限。", active ? .access : .endpoint))
            case "conflict":
                todo.append(SetupItem("conflict", "Santa 已有其他策略", "仅支持本机 Monitor 模式。请联系管理员核对，向导不会覆盖已有策略。"))
            case "ready":
                done += ["Santa 签名", "端点服务响应"]
                if !checkingRules && (firewall || (!santaEnabled && !report.enrolled)) {
                    todo.append(SetupItem("rules", santaEnabled ? "复核 Claude 启动规则" : "接入 Santa",
                        santaEnabled ? santaDetail : "Santa 会观察全机程序启动。接入后，匹配的 Claude 直启限制对所有用户生效。", .enroll))
                } else if checkingRules && firewall {
                    todo.append(SetupItem("audit", "正在核验 Claude 启动规则", "等待管理员助手返回规则核验结果。"))
                }
            default:
                todo.append(SetupItem("unknown", "未能确认 Santa 状态", "请重新检测。"))
            }
        } else if santaOK { done.append("Santa 启动保护") }

        if !firewall {
            if !(requiresSanta && report.santa != "ready") && !todo.contains(where: { $0.action == .enroll }) {
                todo.append(SetupItem("firewall", authorizing ? "等待管理员验证" : "启用系统保护",
                                      "验证专用防火墙和受保护进程身份。密码只在 macOS 窗口中输入。", authorizing ? nil : .authorize))
            }
        } else { done.append("防火墙与进程身份") }
        if manual {
            todo.append(SetupItem("manual", "已保留手动断网", "向导不会自动恢复联网。", .resume))
        } else if firewall && tun && report.proxy == "ok" {
            if vpnReady && ready { done.append("VPN 与网关") }
            else { todo.append(SetupItem("vpn", "等待 VPN 和网关检查", vpnReady ? reason : vpnReason)) }
        }
        return (todo, done)
    }
}
