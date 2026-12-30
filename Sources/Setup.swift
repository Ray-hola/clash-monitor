import AppKit
import CryptoKit
import Darwin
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
    let builtinConfigured: Bool?

    init(proxy: String, managed: Bool, cli: String, santa: String,
         enrolled: Bool, desktopManaged: Bool, checks: Bool,
         builtinConfigured: Bool? = nil) {
        self.proxy = proxy
        self.managed = managed
        self.cli = cli
        self.santa = santa
        self.enrolled = enrolled
        self.desktopManaged = desktopManaged
        self.checks = checks
        self.builtinConfigured = builtinConfigured
    }
}

struct SetupItem: Identifiable {
    enum Action { case download, openVerge, openProxy, sample, endpoint, access, enroll, authorize, resume, guide }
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
    var santaRequestUntil: TimeInterval?
    var checkingInstaller = false
    var installerNote = ""

    static let bundledSanta = Bundle.main.url(forResource: "santa-2026.11", withExtension: "pkg", subdirectory: "Installers")

    static let santaExpectedSize: Int64 = 58_524_602
    static let santaExpectedSHA256 = "c72408b27bc6d1e03ba04e1636a76b68b59be2fa462d3ff02e216caf3867bf22"
    static let santaTeamID = "ZMCG7MLDV9"

    // Same pinned size, digest, signer and macOS security assessment as the
    // protected downloader. A local package never turns on network access.
    static func verifyInstaller(_ file: URL) -> Bool {
        guard let bundled = bundledSanta, file == bundled else { return false }
        let fd = Darwin.open(file.path, O_RDONLY | O_NOFOLLOW)
        guard fd >= 0 else { return false }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var st = stat()
        guard fstat(fd, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFREG,
              st.st_size == santaExpectedSize else {
            return false
        }
        var hasher = SHA256()
        var total: Int64 = 0
        do {
            while let chunk = try handle.read(upToCount: 1 << 20), !chunk.isEmpty {
                total += Int64(chunk.count)
                if total > santaExpectedSize { return false }
                hasher.update(data: chunk)
            }
        } catch {
            return false
        }
        guard total == santaExpectedSize else { return false }
        let digest = hasher.finalize().map { String(format: "%02x", $0) }.joined()
        guard digest == santaExpectedSHA256 else { return false }

        guard let pkgResult = runChecked("/usr/sbin/pkgutil", ["--check-signature", file.path],
                                         timeout: 40, captureStdout: true),
              pkgResult.status == 0 else {
            return false
        }
        let pattern = #"^\s*1\.\s*Developer ID Installer: [^\r\n]+ \("# + santaTeamID + #"\)\s*$"#
        guard let regex = try? NSRegularExpression(pattern: pattern, options: [.anchorsMatchLines]),
              regex.firstMatch(in: pkgResult.stdout,
                               range: NSRange(pkgResult.stdout.startIndex..., in: pkgResult.stdout)) != nil else {
            return false
        }

        guard let spctlResult = runChecked("/usr/sbin/spctl", ["--assess", "--type", "install", file.path],
                                           timeout: 60),
              spctlResult.status == 0 else {
            return false
        }
        return true
    }

    private static func runChecked(_ executable: String, _ arguments: [String],
                                   timeout: TimeInterval, captureStdout: Bool = false) -> (status: Int32, stdout: String)? {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: executable)
        p.arguments = arguments
        p.environment = ["PATH": "/usr/bin:/bin:/usr/sbin", "LC_ALL": "C"]
        let outPipe = captureStdout ? Pipe() : nil
        p.standardOutput = outPipe ?? FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        do { try p.run() } catch { return nil }
        var stdoutData = Data()
        let group = DispatchGroup()
        if let outPipe {
            group.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                stdoutData = outPipe.fileHandleForReading.readDataToEndOfFile()
                group.leave()
            }
        }
        let deadline = ProcessInfo.processInfo.systemUptime + timeout
        while p.isRunning && ProcessInfo.processInfo.systemUptime < deadline {
            Thread.sleep(forTimeInterval: 0.03)
        }
        if p.isRunning {
            p.terminate()
            _ = group.wait(timeout: .now() + 1)
            return nil
        }
        _ = group.wait(timeout: .now() + 1)
        return (p.terminationStatus, String(data: stdoutData, encoding: .utf8) ?? "")
    }

    static func runtimeAvailable() -> Bool {
        // Non-.app test harnesses (such as SetupFlow) do not ship an embedded app bundle.
        guard Bundle.main.bundleURL.pathExtension == "app" else { return true }
        let fm = FileManager.default
        let contents = Bundle.main.bundleURL.appendingPathComponent("Contents", isDirectory: true)
        let macOS = contents.appendingPathComponent("MacOS", isDirectory: true)
        for name in ["cfc-gateway", "cfc-checks", "cm-helper"] {
            let path = macOS.appendingPathComponent(name).path
            guard (try? fm.attributesOfItem(atPath: path)[.type] as? FileAttributeType) == .typeRegular,
                  fm.isExecutableFile(atPath: path) else {
                return false
            }
        }
        let dylib = contents.appendingPathComponent("Frameworks/CMStatus.dylib").path
        guard (try? fm.attributesOfItem(atPath: dylib)[.type] as? FileAttributeType) == .typeRegular,
              fm.isReadableFile(atPath: dylib) else {
            return false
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

    // Use the same verified setup report on all three pages. A missing or stale
    // observation cannot authorize a reinstall or substitute for the live audit.
    var santaMissing: Bool {
        setup.report?.santa == "missing" && !requiresSanta && !santaOK && santaUpdate.original.isEmpty
    }

    var santaStatus: String {
        switch setup.report?.santa {
        case "ready":
            if santaEnabled || santaOK { return santaDetail }
            return "Santa 已安装，等待接入启动保护"
        case "missing":
            guard santaMissing else { return "已有保护记录，未找到 Santa 组件，请复查" }
            if setup.checkingInstaller { return "正在核验随附的 Santa 官方安装包…" }
            if !setup.installerNote.isEmpty { return setup.installerNote }
            if SetupState.bundledSanta != nil { return "已随附官方安装包，无需下载。Santa 可观察全机程序启动，请在 macOS 安装器中确认。" }
            if setup.santaRequestUntil != nil { return "等待系统保护和代理检查通过，随后自动下载" }
            if ["downloading", "prepared", "failed"].contains(santaUpdate.phase) { return santaUpdate.detail }
            return manual ? "手动断网中，恢复后可在这里安装" : "可在此下载并验证官方安装包。Santa 可观察全机程序启动，安装时由 macOS 请求确认。"
        case "extension": return "Santa 已安装，等待启用端点安全扩展"
        case "service", "unknown": return "Santa 已安装，请复查服务与系统权限"
        case "conflict": return "Santa 已安装，已有其他策略"
        case "untrusted": return "Santa 组件未通过验证，请核对来源"
        default: return setup.failed ? "暂时无法确认 Santa 状态，请重新检测" : "正在检查 Santa…"
        }
    }

    var canStartSantaInstall: Bool {
        santaMissing && setup.runtime == true && !setup.failed && (!manual || SetupState.bundledSanta != nil) && !fatal && !authorizing &&
        !switching && !setup.checking && !setup.checkingInstaller && setup.santaRequestUntil == nil && !santaUpdate.busy
    }

    func requestSantaInstall() {
        guard canStartSantaInstall else { return }
        if let file = SetupState.bundledSanta {
            setup.checkingInstaller = true
            setup.installerNote = ""
            Task {
                let valid = await Task.detached(priority: .userInitiated) { SetupState.verifyInstaller(file) }.value
                defer { setup.checkingInstaller = false }
                guard valid else {
                    setup.installerNote = "随附安装包未通过验证，已停止。请核对完整版的签名和校验值。"
                    return
                }
                guard santaMissing, !fatal, !switching, !authorizing,
                      !FileManager.default.fileExists(atPath: "/Applications/Santa.app") else {
                    setup.installerNote = "本机状态已变化，已取消安装。请重新检测。"
                    refreshSetup()
                    return
                }
                do {
                    let installer = URL(fileURLWithPath: "/System/Library/CoreServices/Installer.app")
                    _ = try await NSWorkspace.shared.open([file], withApplicationAt: installer, configuration: .init())
                    setup.installerNote = "安装包已通过验证。请在系统窗口完成安装，返回后自动复查。"
                } catch {
                    setup.installerNote = "未能打开 macOS 安装器，请重试。"
                }
            }
            return
        }
        setup.santaRequestUntil = ProcessInfo.processInfo.systemUptime + 90
        if !firewall { send("authorize") }
        else { refreshSetup() }
    }

    func continueSantaInstall() {
        guard let until = setup.santaRequestUntil else { return }
        guard santaMissing, !setup.failed, !manual, !fatal, ProcessInfo.processInfo.systemUptime < until else {
            setup.santaRequestUntil = nil
            return
        }
        guard ready && firewall && vpnReady && tun && !authorizing && !updateBusy && !setup.checking else { return }
        setup.santaRequestUntil = nil
        send("santa-install")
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
            return ([SetupItem("runtime", "原生核心不可用", "应用包内缺少原生核心组件，请重新安装完整版 Claude Monitor。", .guide)], [])
        }
        guard setup.runtime == true else { return ([], []) }
        done.append("原生核心")
        if fatal {
            return ([SetupItem("fatal", "网关未启动", reason)], done)
        }
        guard let report = setup.report else {
            if setup.failed { todo.append(SetupItem("error", "未能完成检查", "稍后重新检测。现有保护设置保持不变。")) }
            return (todo, done)
        }
        if report.checks { done.append("检测组件和辅助入口") }
        else { todo.append(SetupItem("checks", "组件缺失或版本不一致", "请从同一版本的 Claude Monitor 安装包重新安装三个应用。", .guide)) }

        let internalProxy = hasLiveStatus ? managed : (managed || report.managed)
        let effectiveBuiltinConfigured = proxyStatus?.builtinConfigured ?? report.builtinConfigured
        let portName = internalProxy ? "内置 Airlock 内核" : "7893 专用入口"
        if internalProxy && effectiveBuiltinConfigured == false {
            todo.append(SetupItem("config", "导入内置代理配置", "已选择内置 Airlock 内核模式，但尚未导入节点配置。请前往「代理」页面导入 airlock://、cm://、client-profile.json 或本地配置。", .openProxy))
        } else if report.proxy == "controller" {
            if internalProxy {
                todo.append(SetupItem("controller", "等待内置代理内核", "启用系统保护后自动核验内置代理内核。"))
            } else if NSWorkspace.shared.urlForApplication(withBundleIdentifier: "io.github.clash-verge-rev.clash-verge-rev") == nil {
                todo.append(SetupItem(
                    "controller",
                    "配置代理（内置 Airlock 或 Clash Verge）",
                    "未检测到 Clash Verge Rev。可直接前往「代理」页面导入 Airlock 纯 Rust 安全内核节点，无需安装第三方代理软件；也可选择安装并运行 Clash Verge Rev。",
                    .openProxy
                ))
            } else {
                todo.append(SetupItem(
                    "controller",
                    "连接 Clash Verge Rev",
                    "尚未连接到本机控制服务。打开 Clash Verge Rev 确认代理内核正在运行，或前往「代理」页面改用内置 Airlock 内核。",
                    .openVerge
                ))
            }
        } else {
            done.append(internalProxy ? "自研安全内核" : "Clash Verge Rev")
            if tun { done.append(internalProxy ? "应用隔离" : "TUN 与自动路由") }
            else {
                todo.append(SetupItem("tun", internalProxy ? "检查应用隔离" : "开启 TUN 和自动路由",
                                      tunReason, internalProxy ? nil : .openVerge))
            }
            switch report.proxy {
            case "ok": done.append(portName)
            case "config":
                todo.append(SetupItem("config", internalProxy ? "导入内置代理配置" : "检查代理配置文件",
                    internalProxy ? "尚未配置或未能读取内置代理的运行配置。请前往「代理」页面导入或检查配置。" :
                    "未找到 Clash Verge 运行配置或当前用户没有读取权限。请核对配置和访问权限。",
                    internalProxy ? .openProxy : .openVerge))
            case "listener":
                todo.append(SetupItem("listener", portName + "未监听", "已验证配置，但无法连接本机端口。请检查内核是否已加载配置。", internalProxy ? nil : .openVerge))
            default:
                todo.append(SetupItem("route", "核对" + portName, internalProxy ? "未能确认内置代理路径。" :
                    "使用 127.0.0.1:7893 的唯一 mixed 入口，固定到不含 DIRECT 的纯代理组。复制后请替换示例组名。", internalProxy ? nil : .sample))
            }
        }

        if report.cli == "ok" { done.append("claude-guard") }
        else if report.cli == "location" {
            todo.append(SetupItem("location", "确认应用位置", "请将 Claude Monitor 的三个应用一起放进当前用户的 ~/Applications，再从那里打开。", .guide))
        } else {
            todo.append(SetupItem("cli", "检查终端快捷入口", "未覆盖已有命令或异常目录。仍可从概览启动 Claude Code。", .guide))
        }

        let checkingRules = setup.activeEnrollment || (santaEnabled && !santaOK && santaDetail.contains("等待核验"))
        if needsSantaSetup {
            switch report.santa {
            case "missing":
                todo.append(SetupItem("santa", santaMissing ? "安装 Santa" : "复查 Santa", santaStatus, .download))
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
