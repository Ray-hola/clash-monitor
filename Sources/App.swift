import SwiftUI
import AppKit

struct VPNCheckRow: Identifiable, Equatable {
    let id: String
    let title: String
    let ok: Bool
    let detail: String
}

struct MonitoringState: Equatable {
    var dns = "等待系统保护"
    var state = "paused"
    var busy = false
    var requested = false
    var retry = false
    var checked: Date?
    var exitChange: Date?
    var peers = "等待连接抽查"
    var other = 0
    var partial = true

    init(_ value: [String: Any]? = nil) {
        guard let value else { return }
        dns = value["detail"] as? String ?? "未取得解析器样本"
        state = value["state"] as? String ?? "unknown"
        busy = value["busy"] as? Bool ?? false
        requested = value["requested"] as? Bool ?? false
        retry = value["retry"] as? Bool ?? false
        if let t = value["checked"] as? Double { checked = Date(timeIntervalSince1970: t) }
        if let t = value["exit_change"] as? Double { exitChange = Date(timeIntervalSince1970: t) }
        guard let sample = value["peers"] as? [String: Int],
              let count = sample["processes"], let gateway = sample["gateway"],
              let extra = sample["other"], let missed = sample["partial"] else { return }
        other = extra
        partial = missed > 0
        peers = "\(count) 个进程 · \(gateway) 条连接指向网关"
        if extra > 0 { peers += " · \(extra) 条其他连接" }
        if partial { peers += " · \(missed) 个进程采样不完整" }
    }
}

struct DesktopUpdateState: Equatable {
    var phase = "idle"
    var detail = ""
    var original = ""
    var cached = ""
    var previous = ""
    var latest = ""
    var done = 0
    var total = 0
    var busy: Bool { ["checking", "downloading", "verifying"].contains(phase) }

    init(_ value: [String: Any]? = nil) {
        guard let value else { return }
        phase = value["phase"] as? String ?? "idle"
        detail = value["detail"] as? String ?? ""
        original = value["original"] as? String ?? ""
        cached = value["cached"] as? String ?? ""
        previous = value["previous"] as? String ?? ""
        latest = value["latest"] as? String ?? ""
        done = value["done"] as? Int ?? 0
        total = value["total"] as? Int ?? 0
    }
}

struct CheckTimes: Equatable {
    let checked: Date?
    let due: Date?
    init(_ fields: [String: Any]? = nil) {
        checked = (fields?["checked"] as? Double).map { Date(timeIntervalSince1970: $0) }
        due = (fields?["due"] as? Double).flatMap { $0 > 0 ? Date(timeIntervalSince1970: $0) : nil }
    }
}

struct RateSample {
    let stamp: TimeInterval
    let incoming: Double
    let outgoing: Double
}

// Keep only one minute of real counter deltas in memory. A sleep, counter
// reset, or newly opened gate starts a fresh trace with no invented history.
struct TrafficWindow {
    private var last: (time: TimeInterval, down: Int, up: Int)?
    private(set) var samples: [RateSample] = []
    mutating func record(time: TimeInterval, down: Int, up: Int) {
        defer { last = (time, down, up) }
        guard let old = last, down >= old.down, up >= old.up,
              (0.1...3.0).contains(time - old.time) else {
            samples.removeAll(keepingCapacity: true)
            return
        }
        samples.append(RateSample(stamp: time, incoming: Double(down - old.down) / (time - old.time),
                                  outgoing: Double(up - old.up) / (time - old.time)))
        samples.removeAll { time - $0.stamp > 60 }
    }
}

@MainActor final class GuardModel: ObservableObject {
    @Published var ready = false
    @Published var manual = false
    @Published var firewall = false
    @Published var auditedProcesses = 0
    @Published var outsideClaude = -1
    @Published var santaEnabled = false
    @Published var santaOK = false
    @Published var santaDetail = "等待核验启动规则"
    @Published var updateDetail = ""
    @Published var updateOK = false
    @Published var desktopUpdate = DesktopUpdateState()
    @Published var monitorUpdate = DesktopUpdateState()
    @Published var santaUpdate = DesktopUpdateState()
    @Published var serviceVersion = ""
    @Published var transferVersion = ""
    @Published var servicePID = 0
    @Published var switching = false
    let consoleVersion = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? ""
    private var acknowledgedConsole = false
    @Published var autoUpgrade = true {
        didSet {
            preferences.set(autoUpgrade, forKey: "CompatibleUpdates")
            if resident { send("auto-upgrade", target: autoUpgrade ? "on" : "off") }
        }
    }
    @Published var desktopTimes = CheckTimes()
    @Published var monitorTimes = CheckTimes()
    @Published var interval = 24 {
        didSet {
            preferences.set(interval, forKey: "ReleaseCheckHours")
            send("update-interval", target: String(interval))
        }
    }
    @Published var traffic = TrafficWindow()
    var canCheck: Bool { ready && firewall && santaOK && !authorizing && !fatal }
    var updateCount: Int { [desktopUpdate, monitorUpdate].filter { $0.phase == "available" }.count }
    var updateBusy: Bool { desktopUpdate.busy || monitorUpdate.busy || switching }
    @Published var monitoring = MonitoringState()
    var scopeWarning: String? {
        if outsideClaude < 0 { return "尚未核实外部启动的 Claude 进程" }
        if outsideClaude > 0 { return "发现 \(outsideClaude) 个 Claude 进程未受网关保护，请保存工作并从保护入口重新打开" }
        if santaEnabled && !santaOK { return santaDetail }
        if monitoring.other > 0 { return "连接抽查发现非网关对端，请核实连接来源和方向" }
        if monitoring.state == "warning" { return monitoring.dns + "，请在「Claude 检测」中复核" }
        return nil
    }
    @Published var tun = false
    @Published var tunDevice = ""
    @Published var tunReason = "等待确认 Clash TUN 状态"
    @Published var reason = "正在准备本地网关…"
    @Published var message = ""
    @Published var fatal = false
    @Published var authorizing = false
    @Published var claude = false
    @Published var codeAvailable = false
    @Published var codeSessions = 0
    @Published var codeEntry = "guard"
    var codeSubtitle: String {
        switch codeEntry {
        case "claude": return "本机命令  claude"
        case "changed": return "入口已变化，请用 claude-guard"
        default: return "终端命令  claude-guard"
        }
    }
    @Published var chrome = false
    @Published var chromium = false
    @Published var managed = false
    @Published var upstream = 7893
    @Published var routeInfo = [String: String]()
    @Published var routeNote = ""
    @Published var latency = 0
    @Published var connections = 0
    @Published var upload = 0
    @Published var download = 0
    @Published var port = 0
    @Published var vpnReady = false
    var vpnRetrying: Bool { vpnReady && vpnReason.hasPrefix("出口查询暂时不可用") }
    @Published var vpnReason = "等待 VPN 必检"
    @Published var vpnChecks: [VPNCheckRow] = []
    private var process: Process?
    private var resident = false
    private let input = Pipe()
    private let output = Pipe()
    private var buffer = Data()
    private var pendingTarget: String?
    private var claudePID: Int32 = 0
    private var chromePID: Int32 = 0
    private var chromiumPID: Int32 = 0
    private let bundleIDs = ["claude": "com.anthropic.claudefordesktop", "chrome": "com.google.Chrome",
                             "chromium": "org.chromium.Chromium"]
    var chromiumInstalled: Bool {
        let path = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Applications/Clash Chromium.app/Contents/Helpers/Chromium.app/Contents/MacOS/Chromium")
        return FileManager.default.isExecutableFile(atPath: path.path)
    }
    @Published var selectedPage: ConsolePage = .protection
    @Published var setup = SetupState()
    private let preferences: UserDefaults
    private var checkingRuntime = false
    private var quitting = false
    let checks = ChecksModel()
    var showConsole: (() -> Void)?

    init(preferences: UserDefaults = .standard) {
        self.preferences = preferences
        self.autoUpgrade = preferences.object(forKey: "CompatibleUpdates") as? Bool ?? true
        // Migrate existing installations without interrupting an already configured launch.
        if preferences.object(forKey: "SetupAcknowledged") == nil {
            let record = NSHomeDirectory() + "/Library/Application Support/ClashForClaude/gateway.json"
            preferences.set(FileManager.default.fileExists(atPath: record), forKey: "SetupAcknowledged")
        }
        setup.deferred = preferences.bool(forKey: "SetupAcknowledged")
        setup.basic = preferences.bool(forKey: "SetupBasicOnly")
        if let hours = preferences.object(forKey: "ReleaseCheckHours") as? Int,
           [0, 6, 24, 168].contains(hours) { interval = hours }
        checks.showProtection = { [weak self] in self?.selectedPage = .protection }
        if let i = CommandLine.arguments.firstIndex(of: "--launch"), CommandLine.arguments.count > i + 1 {
            let target = CommandLine.arguments[i + 1]
            if target == "code" || bundleIDs[target] != nil { pendingTarget = target }
        }
    }

    func start() {
        guard process == nil, !checkingRuntime, !quitting, !fatal else { return }
        checkingRuntime = true
        setup.checking = true
        Task {
            let available = await Task.detached(priority: .userInitiated) { SetupState.runtimeAvailable() }.value
            checkingRuntime = false
            guard !quitting else { return }
            setup.runtime = available
            setup.checking = false
            if available {
                startBackend()
            } else {
                reason = "未找到可用的系统 Python 3.9+，请检查命令行工具"
                showSetupIfNeeded()
            }
        }
    }

    private func showSetupIfNeeded() {
        guard !setup.shown && !setup.deferred else { return }
        setup.shown = true
        if pendingTarget == nil && selectedPage == .protection { selectedPage = .setup }
    }

    private func rememberSetup() {
        guard !setup.deferred else { return }
        setup.deferred = true
        preferences.set(true, forKey: "SetupAcknowledged")
    }

    func finishSetup() {
        rememberSetup()
        selectedPage = .protection
    }

    func selectBasic(_ basic: Bool) {
        guard !requiresSanta && !setup.activeEnrollment else { return }
        setup.basic = basic
        preferences.set(basic, forKey: "SetupBasicOnly")
    }

    func refreshSetup() {
        guard !quitting, !fatal, !setup.checking, !authorizing else { return }
        guard process?.isRunning == true else { start(); return }
        setup.checking = true
        send("setup")
    }

    private func startBackend() {
        guard let script = Bundle.main.path(forResource: "guard", ofType: "py") else {
            reason = "安装不完整：缺少网关程序"; fatal = true; return
        }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        resident = Bundle.main.bundleURL.pathExtension == "app"
        p.arguments = (resident ? ["-IB", "-u", script, "--attach"] : ["-B", "-u", script]) +
            (CommandLine.arguments.contains("--verify-isolation") ? ["--verify-isolation"] : [])
        p.standardInput = input
        p.standardOutput = output
        p.standardError = FileHandle.nullDevice
        output.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            guard !data.isEmpty else { return }
            Task { @MainActor in self?.consume(data) }
        }
        p.terminationHandler = { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                self.ready = false
                if !self.fatal { self.reason = "控制通道已断开，无法确认保护状态。请重新打开控制台。" }
                self.fatal = true
                self.setup.checking = false
                self.setup.santaRequestUntil = nil
                self.authorizing = false
                self.monitoring = MonitoringState()
                self.desktopUpdate = DesktopUpdateState()
                self.firewall = false
                self.vpnReady = false
            }
        }
        do {
            try p.run()
            process = p
            if resident { send("auto-upgrade", target: autoUpgrade ? "on" : "off") }
            send("update-interval", target: String(interval))
            refreshSetup()
            // Fresh installs may enroll Santa and prepare PF with one administrator prompt.
            // Existing and explicit launches retain their original automatic self-check.
            if CommandLine.arguments.contains("--enable-santa") { send("santa") }
            else if CommandLine.arguments.contains("--authorize") ||
                        ((setup.deferred || pendingTarget != nil) &&
                         (preferences.object(forKey: "AutoProtectOnLaunch") as? Bool ?? true)) {
                let reuse = resident && !CommandLine.arguments.contains("--authorize") && !CommandLine.arguments.contains("--verify-isolation")
                send(reuse ? "auto-authorize" : "authorize", target: pendingTarget == "chromium" ? pendingTarget : nil)
            }
            showSetupIfNeeded()
        }
        catch { reason = error.localizedDescription; fatal = true }
    }

    private func update<T: Equatable>(_ key: ReferenceWritableKeyPath<GuardModel, T>, _ value: T) {
        if self[keyPath: key] != value { self[keyPath: key] = value }
    }

    private func consume(_ data: Data) {
        buffer.append(data)
        while let end = buffer.firstIndex(of: 10) {
            let line = Data(buffer[..<end])
            buffer.removeSubrange(...end)
            guard let d = try? JSONSerialization.jsonObject(with: line) as? [String: Any] else { continue }
            switch d["event"] as? String {
            case "replace":
                if resident, let target = d["version"] as? String, target != consoleVersion {
                    NSApplication.shared.terminate(nil)
                }
            case "setup":
                setup.report = (d["report"] as? [String: Any]).flatMap { report in
                    guard let data = try? JSONSerialization.data(withJSONObject: report) else { return nil }
                    return try? JSONDecoder().decode(SetupReport.self, from: data)
                }
                setup.failed = setup.report == nil
                setup.checking = false
                setup.lastChecked = Date()
            case "status":
                update(\.monitoring, MonitoringState(d["monitoring"] as? [String: Any]))
                update(\.ready, d["ready"] as? Bool ?? false)
                update(\.manual, d["manual"] as? Bool ?? false)
                update(\.firewall, d["firewall"] as? Bool ?? false)
                update(\.auditedProcesses, d["audited_processes"] as? Int ?? 0)
                let santa = d["santa"] as? [String: Any]
                update(\.santaOK, santa?["ok"] as? Bool ?? false)
                update(\.santaEnabled, santa?["enabled"] as? Bool ?? false)
                update(\.santaDetail, santa?["detail"] as? String ?? "尚未接入 Santa")
                if santaEnabled && setup.activeEnrollment { setup.activeEnrollment = false }
                let review = d["claude_updates"] as? [String: Any]
                update(\.updateDetail, review?["detail"] as? String ?? "")
                update(\.updateOK, review?["ok"] as? Bool ?? false)
                update(\.desktopUpdate, DesktopUpdateState(d["desktop_update"] as? [String: Any]))
                update(\.monitorUpdate, DesktopUpdateState(d["monitor_update"] as? [String: Any]))
                if let runtime = d["runtime"] as? [String: Any] {
                    update(\.serviceVersion, runtime["service"] as? String ?? "")
                    update(\.transferVersion, runtime["transfer"] as? String ?? "")
                    update(\.servicePID, runtime["pid"] as? Int ?? 0)
                    update(\.switching, runtime["busy"] as? Bool ?? false)
                    update(\.santaUpdate, DesktopUpdateState(runtime["santa"] as? [String: Any]))
                }
                let schedule = d["check_schedule"] as? [String: [String: Any]]
                update(\.desktopTimes, CheckTimes(schedule?["desktop"]))
                update(\.monitorTimes, CheckTimes(schedule?["monitor"]))
                update(\.outsideClaude, d["outside_claude"] as? Int ?? -1)
                update(\.tun, d["tun"] as? Bool ?? false)
                update(\.tunDevice, d["tun_device"] as? String ?? "")
                update(\.tunReason, d["tun_reason"] as? String ?? "无法确认 Clash TUN 状态")
                update(\.managed, d["managed"] as? Bool ?? false)
                update(\.reason, d["reason"] as? String ?? "等待状态")
                update(\.claude, d["claude"] as? Bool ?? false)
                update(\.codeAvailable, d["code_available"] as? Bool ?? false)
                update(\.codeSessions, d["code_sessions"] as? Int ?? 0)
                update(\.codeEntry, d["code_entry"] as? String ?? "guard")
                update(\.chrome, d["chrome"] as? Bool ?? false)
                update(\.chromium, d["chromium"] as? Bool ?? false)
                claudePID = Int32(d["claude_pid"] as? Int ?? 0)
                chromePID = Int32(d["chrome_pid"] as? Int ?? 0)
                chromiumPID = Int32(d["chromium_pid"] as? Int ?? 0)
                update(\.upstream, d["upstream"] as? Int ?? 7893)
                update(\.routeInfo, d["route"] as? [String: String] ?? [:])
                update(\.routeNote, d["route_note"] as? String ?? "")
                update(\.latency, d["latency"] as? Int ?? 0)
                update(\.connections, d["connections"] as? Int ?? 0)
                update(\.upload, d["upload"] as? Int ?? 0)
                update(\.download, d["download"] as? Int ?? 0)
                traffic.record(time: Date.timeIntervalSinceReferenceDate, down: download, up: upload)
                update(\.port, d["port"] as? Int ?? 0)
                update(\.vpnReady, d["vpn"] as? Bool ?? false)
                if let report = d["vpn_result"] as? [String: Any] {
                    update(\.vpnReason, report["reason"] as? String ?? "等待 VPN 必检")
                    let rows = (report["checks"] as? [[String: Any]] ?? []).map {
                        VPNCheckRow(id: $0["key"] as? String ?? UUID().uuidString,
                            title: $0["title"] as? String ?? "检测项", ok: $0["ok"] as? Bool ?? false,
                            detail: $0["detail"] as? String ?? "")
                    }
                    update(\.vpnChecks, rows)
                }
                checks.updateGateway(d)
                if resident && !acknowledgedConsole && ready && firewall && santaOK && tun && vpnReady {
                    acknowledgedConsole = true
                    send("console-ready", target: consoleVersion)
                }
                processPendingLaunch()
            case "error", "info":
                update(\.message, d["message"] as? String ?? "")
                if d["authorized"] as? Bool == true {
                    authorizing = false
                    setup.activeEnrollment = false
                    if selectedPage == .setup || setup.santaRequestUntil != nil { refreshSetup() }
                }
                if d["event"] as? String == "error" {
                    setup.santaRequestUntil = nil
                    if authorizing { setup.authorizationError = message }
                    setup.activeEnrollment = false
                    authorizing = false
                    pendingTarget = nil
                }
            case "fatal":
                reason = d["message"] as? String ?? "网关启动失败"
                fatal = true; ready = false; authorizing = false
            default: break
            }
            continueSantaInstall()
            if !setup.deferred && setupComplete { rememberSetup() }
        }
    }

    func receiveLaunchURL(_ url: URL) {
        if url.scheme == "clashforclaude", url.host == "checks", url.query == nil, url.fragment == nil,
           url.path.isEmpty || url.path == "/" { openFullChecks(); return }

        guard url.scheme == "clashforclaude", url.host == "launch", url.query == nil,
              url.fragment == nil, url.path.hasPrefix("/") else { return }
        let target = String(url.path.dropFirst())
        if bundleIDs[target] != nil { requestLaunch(target) }
    }

    func requestLaunch(_ target: String) {
        guard target == "code" || bundleIDs[target] != nil else { return }
        pendingTarget = target
        start()
        if target == "code", firewall, !codeAvailable, !authorizing {
            send("authorize")
            return
        }
        processPendingLaunch()
    }

    private func processPendingLaunch() {
        guard let target = pendingTarget, process?.isRunning == true, !fatal else { return }
        if target == "code" {
            guard !authorizing else { return }
            if !firewall || (chromiumInstalled && !managed) {
                send("authorize")
                return
            }
            guard ready else {
                message = manual ? "请先解除手动断网" : "等待隔离、代理和 VPN 检测通过"
                return
            }
            pendingTarget = nil
            guard codeAvailable else {
                message = "Claude Code 启动器尚未就绪，请重新启用系统保护"
                return
            }
            guard let command = Bundle.main.url(forResource: "Claude Code", withExtension: "command"),
                  let terminal = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.apple.Terminal")
            else { message = "找不到 Claude Code 启动器或系统终端"; return }
            NSWorkspace.shared.open([command], withApplicationAt: terminal, configuration: .init()) { _, error in
                if error != nil {
                    Task { @MainActor in self.message = "无法打开系统终端，请在项目目录运行 claude-guard" }
                }
            }
            return
        }
        guard let expected = bundleIDs[target] else { return }
        let pid = target == "claude" ? claudePID : (target == "chrome" ? chromePID : chromiumPID)
        if pid > 0, (!chromiumInstalled || (managed && firewall)),
           let app = NSRunningApplication(processIdentifier: pid) {
            if app.bundleIdentifier == expected {
                pendingTarget = nil
                if app.isHidden { app.unhide() }
                if target == "claude" {
                    // Electron stays alive when its last window closes. Activation
                    // alone cannot recreate a window. Address the verified PID,
                    // never the bundle ID (it can resolve to an unmanaged copy).
                    let event = NSAppleEventDescriptor(
                        eventClass: AEEventClass(kCoreEventClass), eventID: AEEventID(kAEReopenApplication),
                        targetDescriptor: NSAppleEventDescriptor(processIdentifier: pid),
                        returnID: AEReturnID(kAutoGenerateReturnID),
                        transactionID: AETransactionID(kAnyTransactionID))
                    do {
                        _ = try event.sendEvent(options: [.noReply, .neverInteract], timeout: 2)
                    } catch {
                        app.activate(options: [.activateAllWindows, .activateIgnoringOtherApps])
                        message = "无法重新打开 Claude 窗口，请完全退出 Claude 再从保护入口启动。"
                        return
                    }
                }
                app.activate(options: [.activateAllWindows, .activateIgnoringOtherApps])
                message = "已切换到现有受保护实例"
                return
            }
        }
        if !firewall || (chromiumInstalled && !managed) {
            if !authorizing { send("authorize", target: target == "chromium" ? target : nil) }
        } else if ready {
            pendingTarget = nil
            send("launch", target: target)
        } else {
            message = manual ? "已请求启动；请先在控制台解除手动断网" : "已请求启动；等待应用隔离与代理通过检测"
        }
    }

    func send(_ action: String, target: String? = nil) {
        if action == "block" || action == "santa" { setup.santaRequestUntil = nil }
        guard process?.isRunning == true else { return }
        if action == "authorize" || action == "santa" || action == "auto-authorize" {
            guard !authorizing else { return }
            setup.authorizationError = ""
            setup.activeEnrollment = action == "santa"
            authorizing = true
        }
        var command = ["action": action]
        if let target { command["target"] = target }
        guard var data = try? JSONSerialization.data(withJSONObject: command) else { return }
        data.append(10)
        do { try input.fileHandleForWriting.write(contentsOf: data) }
        catch {
            ready = false; authorizing = false
            setup.activeEnrollment = false
            setup.checking = false
            setup.santaRequestUntil = nil
            message = "无法连接网关，受保护应用保持断网"
        }
    }

    func openFullChecks() {
        selectedPage = .claude
        showConsole?()
        NSApp.activate(ignoringOtherApps: true)
    }

    func openUpdates() {
        selectedPage = .updates
        showConsole?()
        NSApp.activate(ignoringOtherApps: true)
    }

    func shutdown() {
        quitting = true
        checks.stop()
        if !resident { send("quit") }
        // The control pipe belongs to the console only. Stop the gateway explicitly.
        try? input.fileHandleForWriting.close()
    }
}

@MainActor final class AppDelegate: NSObject, NSApplicationDelegate {
    var model: GuardModel? {
        didSet {
            guard let model else { return }
            let urls = queuedURLs
            queuedURLs.removeAll()
            for url in urls { model.receiveLaunchURL(url) }
        }
    }
    private var queuedURLs: [URL] = []
    func application(_ application: NSApplication, open urls: [URL]) {
        if let model { for url in urls { model.receiveLaunchURL(url) } }
        else { queuedURLs.append(contentsOf: urls) }
    }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
    func applicationWillTerminate(_ notification: Notification) { model?.shutdown() }
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        model?.showConsole?()
        return true
    }
}

struct MainConsole: View {
    @ObservedObject var model: GuardModel
    @Environment(\.openWindow) private var openWindow
    var body: some View {
        ConsoleView(model: model).onAppear {
            model.start()
            let action = openWindow
            model.showConsole = { action(id: "console") }
        }
    }
}

@main struct ClashForClaudeApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var delegate
    @StateObject private var model = GuardModel()
    var body: some Scene {
        Window("Clash Monitor", id: "console") {
            MainConsole(model: model).onAppear { delegate.model = model }
        }.defaultSize(width: 1060, height: 720)
            .windowStyle(.hiddenTitleBar)
            .commands {
                CommandGroup(replacing: .newItem) {}
                CommandGroup(after: .appInfo) {
                    Button("检查软件更新…") {
                        model.openUpdates()
                        if model.canCheck && !model.updateBusy { model.send("check-updates") }
                    }
                    Divider()
                    Button("阻断受保护应用") { model.send("block") }.keyboardShortcut("k", modifiers: [.command, .shift])
                    Button("重新检测代理") { model.send("resume") }
                }
            }
        MenuBarExtra("Clash Monitor", systemImage: model.scopeWarning != nil ? "exclamationmark.shield" : (model.ready ? "checkmark.shield" : "network.slash")) {
            Text(model.ready ? "代理正常 · 防火墙保护已就绪" : "受保护应用联网已阻断")
            if let warning = model.scopeWarning { Text(warning) }
            Button("显示控制台") {
                NSApplication.shared.activate(ignoringOtherApps: true)
                model.showConsole?()
            }
            Button(model.updateCount > 0 ? "软件更新 · \(model.updateCount) 个可用" : "软件更新") {
                model.openUpdates()
            }
            Divider()
            Button("打开 Claude") { model.requestLaunch("claude") }
            Button("打开 Claude Code") { model.requestLaunch("code") }
            Button("打开 Clash Chrome") { model.requestLaunch("chrome") }
            if model.chromiumInstalled {
                Button("打开 Clash Chromium") { model.requestLaunch("chromium") }
            }
            Button(model.manual ? "重新检测代理" : "立即断网") { model.send(model.manual ? "resume" : "block") }
            Divider()
            Button("退出控制台（网关继续保护）") { NSApplication.shared.terminate(nil) }
            Button("停止网关并断网") { model.send("quit"); NSApplication.shared.terminate(nil) }
        }
    }
}
