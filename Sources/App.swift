import SwiftUI
import AppKit

struct VPNCheckRow: Identifiable, Equatable {
    let id: String
    let title: String
    let ok: Bool
    let detail: String
}

@MainActor final class GuardModel: ObservableObject {
    @Published var ready = false
    @Published var manual = false
    @Published var firewall = false
    @Published var auditedProcesses = 0
    @Published var tun = false
    @Published var tunDevice = ""
    @Published var tunReason = "等待确认 Clash TUN 状态"
    @Published var reason = "正在准备本地网关…"
    @Published var message = ""
    @Published var fatal = false
    @Published var authorizing = false
    @Published var claude = false
    @Published var chrome = false
    @Published var chromium = false
    @Published var managed = false
    @Published var upstream = 7893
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
    let checks = ChecksModel()
    var showConsole: (() -> Void)?

    init() {
        checks.showProtection = { [weak self] in self?.selectedPage = .protection }
        if let i = CommandLine.arguments.firstIndex(of: "--launch"), CommandLine.arguments.count > i + 1 {
            let target = CommandLine.arguments[i + 1]
            if bundleIDs[target] != nil { pendingTarget = target }
        }
    }

    func start() {
        guard process == nil else { return }
        guard let script = Bundle.main.path(forResource: "guard", ofType: "py") else {
            reason = "安装不完整：缺少网关程序"; fatal = true; return
        }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        p.arguments = ["-u", script] + (CommandLine.arguments.contains("--verify-isolation") ? ["--verify-isolation"] : [])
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
                self.fatal = true
                if self.reason.isEmpty || self.reason.contains("代理正常") {
                    self.reason = "网关已关闭 · 受保护应用保持断网"
                }
            }
        }
        do {
            try p.run()
            process = p
            if CommandLine.arguments.contains("--authorize") { send("authorize") }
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
            case "status":
                update(\.ready, d["ready"] as? Bool ?? false)
                update(\.manual, d["manual"] as? Bool ?? false)
                update(\.firewall, d["firewall"] as? Bool ?? false)
                update(\.auditedProcesses, d["audited_processes"] as? Int ?? 0)
                update(\.tun, d["tun"] as? Bool ?? false)
                update(\.tunDevice, d["tun_device"] as? String ?? "")
                update(\.tunReason, d["tun_reason"] as? String ?? "无法确认 Clash TUN 状态")
                update(\.managed, d["managed"] as? Bool ?? false)
                if authorizing && firewall && (!chromiumInstalled || managed) { authorizing = false }
                update(\.reason, d["reason"] as? String ?? "等待状态")
                update(\.claude, d["claude"] as? Bool ?? false)
                update(\.chrome, d["chrome"] as? Bool ?? false)
                update(\.chromium, d["chromium"] as? Bool ?? false)
                claudePID = Int32(d["claude_pid"] as? Int ?? 0)
                chromePID = Int32(d["chrome_pid"] as? Int ?? 0)
                chromiumPID = Int32(d["chromium_pid"] as? Int ?? 0)
                update(\.upstream, d["upstream"] as? Int ?? 7893)
                update(\.latency, d["latency"] as? Int ?? 0)
                update(\.connections, d["connections"] as? Int ?? 0)
                update(\.upload, d["upload"] as? Int ?? 0)
                update(\.download, d["download"] as? Int ?? 0)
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
                processPendingLaunch()
            case "error", "info":
                update(\.message, d["message"] as? String ?? "")
                if d["event"] as? String == "error" { authorizing = false; pendingTarget = nil }
            case "fatal":
                reason = d["message"] as? String ?? "网关启动失败"
                fatal = true; ready = false
            default: break
            }
        }
    }

    func receiveLaunchURL(_ url: URL) {
        if url.scheme == "clashforclaude", url.host == "checks", url.query == nil, url.fragment == nil,
           url.path.isEmpty || url.path == "/" { openFullChecks(); return }

        guard url.scheme == "clashforclaude", url.host == "launch", url.query == nil,
              url.fragment == nil, url.path.hasPrefix("/") else { return }
        requestLaunch(String(url.path.dropFirst()))
    }

    func requestLaunch(_ target: String) {
        guard bundleIDs[target] != nil else { return }
        pendingTarget = target
        start()
        processPendingLaunch()
    }

    private func processPendingLaunch() {
        guard let target = pendingTarget, let expected = bundleIDs[target], !fatal else { return }
        let pid = target == "claude" ? claudePID : (target == "chrome" ? chromePID : chromiumPID)
        if pid > 0, (!chromiumInstalled || (managed && firewall)),
           let app = NSRunningApplication(processIdentifier: pid) {
            if app.bundleIdentifier == expected {
                pendingTarget = nil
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
        guard process?.isRunning == true else { return }
        if action == "authorize" { authorizing = true }
        var command = ["action": action]
        if let target { command["target"] = target }
        guard var data = try? JSONSerialization.data(withJSONObject: command) else { return }
        data.append(10)
        do { try input.fileHandleForWriting.write(contentsOf: data) }
        catch { ready = false; message = "无法连接网关，受保护应用保持断网" }
    }

    func openFullChecks() {
        selectedPage = .claude
        showConsole?()
        NSApp.activate(ignoringOtherApps: true)
    }

    func shutdown() {
        checks.stop()
        send("quit")
        // Pipe EOF also closes the gate. Sandboxed applications cannot fall back to direct.
        try? input.fileHandleForWriting.close()
    }
}

struct Dashboard: View {
    @EnvironmentObject private var guardModel: GuardModel
    private var stateColor: Color { guardModel.ready ? ConsoleTheme.accent : ConsoleTheme.warning }
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                VStack(alignment: .leading, spacing: 7) {
                    Text("保护状态").font(.system(size: 24, weight: .semibold))
                    Text("管理应用出口与启动条件。").font(.system(size: 12)).foregroundStyle(ConsoleTheme.muted)
                }.padding(.bottom, 4)

                HStack(spacing: 14) {
                    Circle().fill(stateColor).frame(width: 7, height: 7)
                    VStack(alignment: .leading, spacing: 6) {
                        Text(guardModel.ready ? (guardModel.vpnRetrying ? "保护有效 · 出口查询重试中" : "所有必检均已通过") : (guardModel.fatal ? "网关未就绪" : (guardModel.firewall ? "受保护应用已断网" : "等待启用保护")))
                            .font(.system(size: 14, weight: .semibold)).foregroundStyle(stateColor)
                        Text(guardModel.reason).font(.system(size: 12)).foregroundStyle(ConsoleTheme.muted)
                            .fixedSize(horizontal: false, vertical: true)
                        if guardModel.firewall {
                            Text("防火墙规则正常 · 持续核验 \(guardModel.auditedProcesses) 个受保护进程")
                                .font(.system(size: 11)).foregroundStyle(ConsoleTheme.muted)
                        }
                    }
                    Spacer(minLength: 0)
                    if !guardModel.firewall && !guardModel.fatal {
                        Button(guardModel.authorizing ? "等待系统授权…" : "启用系统保护") { guardModel.send("authorize") }
                            .buttonStyle(ConsoleButtonStyle(prominent: true)).disabled(guardModel.authorizing)
                    } else if !guardModel.fatal {
                        Button(guardModel.manual ? "重新检测" : "立即断网") { guardModel.send(guardModel.manual ? "resume" : "block") }
                    }
                }.consoleCard()

                HStack {
                    Text(guardModel.tunReason).font(.system(size: 12))
                        .foregroundStyle(guardModel.tun ? ConsoleTheme.accent : ConsoleTheme.warning)
                    Spacer()
                    Text(guardModel.managed ? "单端口隔离" : "强制 TUN").font(.system(size: 11)).foregroundStyle(ConsoleTheme.muted)
                }.padding(.vertical, 2)

                HStack(alignment: .top, spacing: 14) {
                    appCard(title: "Claude", subtitle: "Dock 统一入口 · 原版桌面 App", active: guardModel.claude, target: "claude")
                    appCard(title: "Clash Chrome", subtitle: "独立实例 · 保留浏览器资料", active: guardModel.chrome, target: "chrome")
                    if guardModel.chromiumInstalled {
                        appCard(title: "Clash Chromium", subtitle: "独立 Chromium 浏览器", active: guardModel.chromium, target: "chromium")
                    }
                }

                VStack(alignment: .leading, spacing: 14) {
                    HStack {
                        Text("启动前检查").font(.system(size: 14, weight: .semibold))
                        Spacer()
                        Text(guardModel.vpnReady ? (guardModel.vpnRetrying ? "上次验证有效 · 正在重试" : "5 / 5 通过") : "未通过则禁止启动")
                            .font(.system(size: 11, weight: .medium))
                            .foregroundStyle(guardModel.vpnReady ? ConsoleTheme.accent : ConsoleTheme.warning)
                    }
                    Text(guardModel.vpnReason).font(.system(size: 12)).foregroundStyle(ConsoleTheme.muted)
                    ForEach(guardModel.vpnChecks) { check in
                        HStack(alignment: .top, spacing: 10) {
                            Circle().fill(check.ok ? ConsoleTheme.accent : ConsoleTheme.warning)
                                .frame(width: 5, height: 5).padding(.top, 5)
                            VStack(alignment: .leading, spacing: 4) {
                                Text(check.title).font(.system(size: 12, weight: .medium))
                                Text(check.detail).font(.system(size: 11)).foregroundStyle(ConsoleTheme.muted).textSelection(.enabled)
                            }
                            Spacer(minLength: 0)
                        }
                    }
                    Text("启动前重新核验。出口查询暂时失败会在原有效期内重试；明确不安全、其他必检失败或重试用尽时阻断。")
                        .font(.system(size: 11)).foregroundStyle(ConsoleTheme.muted).lineSpacing(3)
                }.consoleCard()

                HStack(spacing: 0) {
                    metric("Clash 入口", String(guardModel.upstream))
                    metric("检测耗时", guardModel.latency > 0 ? "\(guardModel.latency) ms" : "—")
                    metric("活动连接", String(guardModel.connections))
                    metric("已转发", ByteCountFormatter.string(fromByteCount: Int64(guardModel.upload + guardModel.download), countStyle: .binary))
                }.consoleCard()

                DisclosureGroup("保护范围与恢复") {
                    VStack(alignment: .leading, spacing: 10) {
                        Text(guardModel.firewall ? "系统防火墙自检通过。" : "请先启用系统防火墙。")
                        Text("经此入口启动的进程只允许连接本地网关。防火墙或代理检查失败时，网关断开受保护应用；保护检查恢复后自动联网。")
                        Text("Dock 入口经过此控制台。Finder、命令行直接启动原版应用仍不受拦截；Cowork 和系统代发请求不在保护范围内。启用保护及启动应用时，macOS 会请求管理员授权。")
                    }.font(.system(size: 11)).foregroundStyle(ConsoleTheme.muted).lineSpacing(3)
                        .frame(maxWidth: .infinity, alignment: .leading).padding(.top, 12)
                }.font(.system(size: 12, weight: .medium)).consoleCard()

                if !guardModel.message.isEmpty {
                    Text(guardModel.message).font(.system(size: 12)).foregroundStyle(ConsoleTheme.muted)
                        .frame(maxWidth: .infinity, alignment: .leading).consoleCard()
                }
                HStack {
                    Text(verbatim: guardModel.port > 0 ? "127.0.0.1:\(guardModel.port) → \(guardModel.managed ? "内置 Mihomo" : "Clash"):\(guardModel.upstream) → Internet" : "启动前默认阻断")
                        .font(.system(size: 10, design: .monospaced)).foregroundStyle(ConsoleTheme.muted)
                    Spacer()
                    Button("查看日志") { NSWorkspace.shared.open(FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/ClashForClaude")) }
                }
            }.frame(maxWidth: 1048).padding(26).frame(maxWidth: .infinity)
        }.frame(minWidth: 720, minHeight: 620)
            .background(ConsoleTheme.background).foregroundStyle(ConsoleTheme.text)
            .buttonStyle(ConsoleButtonStyle())
    }

    private func appCard(title: String, subtitle: String, active: Bool, target: String) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text(title).font(.system(size: 14, weight: .semibold))
                Spacer()
                Text(active ? "保护中" : "未由网关启动").font(.system(size: 10))
                    .foregroundStyle(active ? ConsoleTheme.accent : ConsoleTheme.muted)
            }
            Text(subtitle).font(.system(size: 11)).foregroundStyle(ConsoleTheme.muted)
            Button { guardModel.requestLaunch(target) } label: {
                Text(active ? "切换到应用" : "保护并启动").frame(maxWidth: .infinity)
            }.disabled(guardModel.fatal || guardModel.authorizing)
        }.frame(maxWidth: .infinity, alignment: .leading).consoleCard()
    }
    private func metric(_ title: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 7) {
            Text(title).font(.system(size: 11)).foregroundStyle(ConsoleTheme.muted)
            Text(value).font(.system(size: 16, weight: .semibold, design: .monospaced))
        }.frame(maxWidth: .infinity, alignment: .leading)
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
        if !flag { model?.showConsole?() }
        return true
    }
}

struct MainConsole: View {
    @ObservedObject var model: GuardModel
    @Environment(\.openWindow) private var openWindow
    var body: some View {
        ConsoleView(page: $model.selectedPage, checks: model.checks) {
            Dashboard().environmentObject(model)
        }.onAppear {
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
        }.defaultSize(width: 940, height: 840)
            .commands {
                CommandGroup(replacing: .newItem) {}
                CommandGroup(after: .appInfo) {
                    Button("阻断受保护应用") { model.send("block") }.keyboardShortcut("k", modifiers: [.command, .shift])
                    Button("重新检测代理") { model.send("resume") }
                }
            }
        MenuBarExtra("Clash Monitor", systemImage: model.ready ? "checkmark.shield" : "network.slash") {
            Text(model.ready ? "代理正常 · 防火墙保护已就绪" : "应用联网已阻断")
            Button("显示控制台") {
                NSApplication.shared.activate(ignoringOtherApps: true)
                model.showConsole?()
            }
            Divider()
            Button("打开 Claude") { model.requestLaunch("claude") }
            Button("打开 Clash Chrome") { model.requestLaunch("chrome") }
            if model.chromiumInstalled {
                Button("打开 Clash Chromium") { model.requestLaunch("chromium") }
            }
            Button(model.manual ? "重新检测代理" : "立即断网") { model.send(model.manual ? "resume" : "block") }
            Divider()
            Button("退出网关（受保护应用保持断网）") { NSApplication.shared.terminate(nil) }
        }
    }
}
