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
        if legacyGatewayDetected { return "检测到旧版网关（0.6.2）正在运行，请手动停止后再切换" }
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

    // 0.7.0 Proxy Management & Legacy Gateway Coexistence State (§10.2, §10.3)
    @Published var proxyStatus: ProxyStatusSummary?
    @Published var proxyGroups: [ProxyGroupView] = []
    @Published var proxyLoading = false
    @Published var proxyError: String?
    @Published var legacyGatewayDetected = false
    @Published var legacyGatewayInfo: ControlSocketLegacyGatewayInfo?
    let proxyStore = ProxyStore()
    let trafficStore = TrafficStore()
    let slotsStore = SlotsAndHygieneStore()

    #if CFC_STDIO_TEST_BACKEND
    private var process: Process?
    private var input: Pipe?
    private var output: Pipe?
    private var buffer = Data()
    private var pendingStdioRequests: [UInt64: CheckedContinuation<ControlSocketReply, Error>] = [:]
    private var pendingStdioTimeouts: [UInt64: Task<Void, Never>] = [:]
    private var nextStdioRequestID: UInt64 = 1
    #endif
    private var resident = false
    var hasLiveStatus = false
    private var controlClient: ControlSocketClient?
    private let controlSocketConfiguration: ControlSocketConfiguration?
    private var connectTask: Task<Void, Never>?
    private var connectingSocket = false
    private var activeProxyRPCs = 0
    private var checksInternalPort: Int?
    private var checksInternalToken: String?
    private var checksTokenTask: Task<Void, Never>?
    private var lastStatusForChecks: [String: Any]?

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

    private var usesControlSocket: Bool {
        #if CFC_STDIO_TEST_BACKEND
        return controlSocketConfiguration != nil || Bundle.main.bundleURL.pathExtension == "app"
        #else
        return true
        #endif
    }

    private var isBackendRunning: Bool {
        #if CFC_STDIO_TEST_BACKEND
        if usesControlSocket {
            return controlClient?.isConnected == true
        }
        return process?.isRunning == true
        #else
        return controlClient?.isConnected == true
        #endif
    }

    private var currentProxyGeneration: UInt64 {
        max(proxyStatus?.generation ?? 0, proxyStore.status.generation)
    }

    init(
        preferences: UserDefaults = .standard,
        controlSocketConfiguration: ControlSocketConfiguration? = nil
    ) {
        self.preferences = preferences
        self.controlSocketConfiguration = controlSocketConfiguration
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
        proxyStore.rpcHandler = { [weak self] action, payload in
            guard let self else {
                throw ProxyRpcError(code: .unauthorized, message: "控制台已释放。")
            }
            return try await self.proxyRPC(action, payload: payload)
        }
        trafficStore.rpcHandler = { [weak self] action, payload in
            guard let self else {
                throw ControlSocketError.notConnected
            }
            let reply = try await self.request(action, payload: payload)
            return reply.dataDictionary() ?? [:]
        }
        slotsStore.rpcHandler = { [weak self] action, payload in
            guard let self else {
                throw ControlSocketError.notConnected
            }
            let reply = try await self.request(action, payload: payload)
            return reply.dataDictionary() ?? [:]
        }
        if let i = CommandLine.arguments.firstIndex(of: "--launch"), CommandLine.arguments.count > i + 1 {
            let target = CommandLine.arguments[i + 1]
            if target == "code" || bundleIDs[target] != nil { pendingTarget = target }
        }
    }

    func start() {
        guard !isBackendRunning, !connectingSocket, !checkingRuntime, !quitting, !fatal else { return }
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
                reason = "应用包内缺少原生核心组件，请重新安装完整版 Claude Monitor"
                showSetupIfNeeded()
            }
        }
    }

    func retryConnection() {
        guard !quitting else { return }
        connectTask?.cancel()
        connectTask = nil
        checksTokenTask?.cancel()
        checksTokenTask = nil
        controlClient?.disconnect()
        controlClient = nil
        connectingSocket = false
        fatal = false
        legacyGatewayDetected = false
        legacyGatewayInfo = nil
        proxyError = nil
        reason = "正在重新连接本地网关…"
        start()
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
        guard isBackendRunning else {
            if !connectingSocket { start() }
            return
        }
        setup.checking = true
        send("setup")
    }

    private func startBackend() {
        #if CFC_STDIO_TEST_BACKEND
        if usesControlSocket {
            startSocketBackend()
        } else {
            startStdioTestBackend()
        }
        #else
        startSocketBackend()
        #endif
    }

    private func startSocketBackend() {
        guard !connectingSocket, controlClient?.isConnected != true, !quitting, !fatal else { return }
        resident = true
        connectingSocket = true
        legacyGatewayDetected = false
        legacyGatewayInfo = nil

        let effectiveVersion = consoleVersion.isEmpty ? "0.7.0" : consoleVersion
        let config = controlSocketConfiguration
            ?? ControlSocketConfiguration.production(consoleVersion: effectiveVersion)
        let client = ControlSocketClient(configuration: config) { [weak self] event in
            self?.handleSocketEvent(event)
        }
        controlClient = client

        connectTask?.cancel()
        connectTask = Task { [weak self] in
            guard let self else { return }
            do {
                let attached = try await client.connect()
                guard !self.quitting, self.controlClient === client else { return }
                self.connectingSocket = false
                self.legacyGatewayDetected = false
                self.legacyGatewayInfo = nil
                if !attached.gatewayVersion.isEmpty {
                    self.update(\.serviceVersion, attached.gatewayVersion)
                }
                if attached.gatewayPID > 0 {
                    self.update(\.servicePID, Int(attached.gatewayPID))
                }
                self.onBackendConnected()
                self.trafficStore.setConnected(true)
                self.slotsStore.setConnected(true)
                self.refreshChecksToken()
            } catch is CancellationError {
                guard self.controlClient === client else { return }
                self.connectingSocket = false
            } catch let error as ControlSocketError {
                guard !self.quitting, self.controlClient === client else { return }
                self.connectingSocket = false
                if case .legacyGatewayDetected(let info) = error {
                    self.handleLegacyGatewayDetected(info)
                } else {
                    self.handleFatalConnectionFailure(error.errorDescription ?? "无法连接本地网关")
                }
            } catch {
                guard !self.quitting, self.controlClient === client else { return }
                self.connectingSocket = false
                self.handleFatalConnectionFailure(error.localizedDescription)
            }
        }
    }

    #if CFC_STDIO_TEST_BACKEND
    // Non-bundle stdio backend retained strictly for `tests/run_setup_flow.py` and standalone test harnesses.
    private func startStdioTestBackend() {
        guard let script = Bundle.main.path(forResource: "guard", ofType: "py") else {
            reason = "安装不完整：缺少网关程序"; fatal = true; return
        }
        resident = false
        let inPipe = Pipe()
        let outPipe = Pipe()
        self.input = inPipe
        self.output = outPipe
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        p.arguments = ["-B", "-u", script] +
            (CommandLine.arguments.contains("--verify-isolation") ? ["--verify-isolation"] : [])
        p.standardInput = inPipe
        p.standardOutput = outPipe
        p.standardError = FileHandle.nullDevice
        outPipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            guard !data.isEmpty else { return }
            Task { @MainActor in self?.consume(data) }
        }
        p.terminationHandler = { [weak self] _ in
            Task { @MainActor in
                guard let self, self.process === p else { return }
                outPipe.fileHandleForReading.readabilityHandler = nil
                self.failPendingStdioRequests(ControlSocketError.disconnected("test gateway exited"))
                self.hasLiveStatus = false
                self.resetProxyLoadingState()
                self.proxyStore.resetOnDisconnect()
                self.trafficStore.setConnected(false)
                self.slotsStore.setConnected(false)
                guard !self.quitting else { return }
                self.ready = false
                if !self.fatal { self.reason = "控制通道已断开，无法确认保护状态。请重新打开控制台。" }
                self.fatal = true
                self.setup.checking = false
                self.setup.activeEnrollment = false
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
            onBackendConnected()
        } catch {
            reason = error.localizedDescription
            fatal = true
        }
    }
    #endif

    private func onBackendConnected() {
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
            send(reuse ? "auto-authorize" : "authorize")
        }
        showSetupIfNeeded()
    }

    private func handleLegacyGatewayDetected(_ info: ControlSocketLegacyGatewayInfo) {
        legacyGatewayDetected = true
        legacyGatewayInfo = info
        hasLiveStatus = false
        ready = false
        firewall = false
        vpnReady = false
        authorizing = false
        setup.checking = false
        setup.activeEnrollment = false
        setup.santaRequestUntil = nil
        resetProxyLoadingState()
        proxyStore.resetOnDisconnect()
        trafficStore.setConnected(false)
        slotsStore.setConnected(false)
        reason = ControlSocketError.legacyGatewayDetected(info).localizedDescription
        fatal = true
    }

    private func handleFatalConnectionFailure(_ detail: String) {
        checksInternalPort = nil
        checksInternalToken = nil
        hasLiveStatus = false
        resetProxyLoadingState()
        proxyStore.resetOnDisconnect()
        trafficStore.setConnected(false)
        slotsStore.setConnected(false)
        ready = false
        if !fatal { reason = detail }
        fatal = true
        setup.checking = false
        setup.activeEnrollment = false
        setup.santaRequestUntil = nil
        authorizing = false
        monitoring = MonitoringState()
        desktopUpdate = DesktopUpdateState()
        firewall = false
        vpnReady = false
    }

    private func handleSocketEvent(_ event: ControlSocketEvent) {
        switch event {
        case .attached(let info):
            legacyGatewayDetected = false
            legacyGatewayInfo = nil
            if !info.gatewayVersion.isEmpty { update(\.serviceVersion, info.gatewayVersion) }
            if info.gatewayPID > 0 { update(\.servicePID, Int(info.gatewayPID)) }

        case .legacyGatewayDetected(let info):
            handleLegacyGatewayDetected(info)

        case .status(let data):
            guard let dict = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return }
            handleEvent(dict, rawLine: data)

        case .setup(let data):
            guard let dict = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return }
            handleEvent(dict, rawLine: data)

        case .info(let msg, let authorized):
            var dict: [String: Any] = ["event": "info", "message": msg]
            if let authorized { dict["authorized"] = authorized }
            handleEvent(dict, rawLine: Data())

        case .error(let code, let msg):
            var dict: [String: Any] = ["event": "error", "message": msg]
            if let code { dict["code"] = code.wireValue }
            handleEvent(dict, rawLine: Data())

        case .replace(let version):
            handleEvent(["event": "replace", "version": version], rawLine: Data())

        case .fatal(let msg):
            handleEvent(["event": "fatal", "message": msg], rawLine: Data())

        case .unmatchedReply(let reply):
            handleUnmatchedReply(reply)
            continueSantaInstall()
            if !setup.deferred && setupComplete { rememberSetup() }

        case .unmatchedRPCError(let rpcErr):
            handleUnmatchedRPCError(rpcErr)
            continueSantaInstall()

        case .disconnected(let error):
            guard !quitting else { return }
            checksInternalPort = nil
            checksInternalToken = nil
            hasLiveStatus = false
            resetProxyLoadingState()
            proxyStore.resetOnDisconnect()
            trafficStore.setConnected(false)
            slotsStore.setConnected(false)
            if legacyGatewayDetected { return }
            if case .legacyGatewayDetected(let info) = error {
                handleLegacyGatewayDetected(info)
                return
            }
            let detail: String
            if let error, let desc = error.errorDescription, !desc.isEmpty {
                detail = "控制通道已断开（\(desc)），无法确认保护状态。请重新打开控制台。"
            } else {
                detail = "控制通道已断开，无法确认保护状态。请重新打开控制台。"
            }
            handleFatalConnectionFailure(detail)
        }
    }

    private func refreshChecksToken() {
        guard usesControlSocket, controlClient?.isConnected == true, !quitting else { return }
        checksTokenTask?.cancel()
        checksTokenTask = Task { [weak self] in
            guard let self else { return }
            do {
                let reply = try await self.request("issue-checks-token", payload: ["scope": "checks"])
                guard !Task.isCancelled, !self.quitting else { return }
                let dict = reply.dataDictionary()
                let payload = (dict?["data"] as? [String: Any]) ?? dict
                if let iPort = payload?["internal_port"] as? Int,
                   iPort > 0, iPort <= 65535,
                   let token = payload?["token"] as? String, !token.isEmpty {
                    self.checksInternalPort = iPort
                    self.checksInternalToken = token
                    if let last = self.lastStatusForChecks {
                        self.pushChecksGateway(last)
                    }
                }
            } catch {
                // Keep operating without optional Listener 1B credentials if unsupported.
            }
        }
    }

    private func pushChecksGateway(_ d: [String: Any]) {
        lastStatusForChecks = d
        var payload = d
        let appPort = d["port"] as? Int ?? port
        if let iPort = checksInternalPort, iPort > 0, iPort <= 65535, iPort != appPort,
           let iToken = checksInternalToken, !iToken.isEmpty {
            payload["internal_port"] = iPort
            payload["internal_token"] = iToken
        }
        checks.updateGateway(payload)
    }

    private func update<T: Equatable>(_ key: ReferenceWritableKeyPath<GuardModel, T>, _ value: T) {
        if self[keyPath: key] != value { self[keyPath: key] = value }
    }

    #if CFC_STDIO_TEST_BACKEND
    func consume(_ data: Data) {
        buffer.append(data)
        while let end = buffer.firstIndex(of: 10) {
            let line = Data(buffer[..<end])
            buffer.removeSubrange(...end)
            guard let d = try? JSONSerialization.jsonObject(with: line) as? [String: Any] else { continue }
            handleEvent(d, rawLine: line)
        }
    }
    #endif

    private func handleEvent(_ d: [String: Any], rawLine: Data) {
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
            let prevManaged = managed
            let prevBuiltinConfigured = proxyStatus?.builtinConfigured
            hasLiveStatus = true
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
                if let svc = runtime["service"] as? String, !svc.isEmpty {
                    update(\.serviceVersion, svc)
                }
                if let transfer = runtime["transfer"] as? String, !transfer.isEmpty {
                    update(\.transferVersion, transfer)
                }
                if let pid = runtime["pid"] as? Int, pid > 0 {
                    update(\.servicePID, pid)
                }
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
                    VPNCheckRow(
                        id: ($0["key"] as? String) ?? ($0["id"] as? String) ?? UUID().uuidString,
                        title: $0["title"] as? String ?? "检测项",
                        ok: $0["ok"] as? Bool ?? false,
                        detail: $0["detail"] as? String ?? ""
                    )
                }
                update(\.vpnChecks, rows)
            }
            if let proxyObj = d["proxy"],
               JSONSerialization.isValidJSONObject(proxyObj),
               let proxyData = try? JSONSerialization.data(withJSONObject: proxyObj),
               let summary = try? JSONDecoder().decode(ProxyStatusSummary.self, from: proxyData) {
                update(\.proxyStatus, summary)
                proxyStore.applyStatusSummary(
                    summary,
                    ready: ready,
                    manual: manual,
                    firewall: firewall,
                    connected: true
                )
            } else {
                proxyStore.applyStatusEvent(d)
            }
            let managedChanged = setup.report != nil && (managed != prevManaged)
            let builtinConfiguredChanged: Bool = {
                guard let curr = proxyStatus?.builtinConfigured else { return false }
                if let prev = prevBuiltinConfigured {
                    return prev != curr
                }
                if let reportConfigured = setup.report?.builtinConfigured {
                    return reportConfigured != curr
                }
                return false
            }()
            if managedChanged || builtinConfiguredChanged {
                refreshSetup()
            }
            pushChecksGateway(d)
            if resident && !acknowledgedConsole && ready && firewall && santaOK && tun && vpnReady {
                acknowledgedConsole = true
                send("console-ready", target: consoleVersion.isEmpty ? "0.7.0" : consoleVersion)
            }
            processPendingLaunch()
        case "reply":
            handleReplyEvent(d, rawLine: rawLine)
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
            hasLiveStatus = false
            fatal = true; ready = false; authorizing = false
            resetProxyLoadingState()
            proxyStore.resetOnDisconnect()
            trafficStore.setConnected(false)
            slotsStore.setConnected(false)
        default: break
        }
        continueSantaInstall()
        if !setup.deferred && setupComplete { rememberSetup() }
    }

    private func handleReplyEvent(_ d: [String: Any], rawLine: Data) {
        let id = Self.strictUInt64(d["id"])
        let action = d["action"] as? String
        let ok = Self.strictBool(d["ok"]) ?? false

        if ok {
            let rawData = d["data"].flatMap { Self.encodeJSONFragment($0) }
            let reply = ControlSocketReply(
                id: id ?? 0,
                action: action,
                ok: true,
                rawLineData: rawLine,
                rawData: rawData
            )
            #if CFC_STDIO_TEST_BACKEND
            if let id, let continuation = pendingStdioRequests.removeValue(forKey: id) {
                pendingStdioTimeouts.removeValue(forKey: id)?.cancel()
                continuation.resume(returning: reply)
                return
            }
            #endif
            handleUnmatchedReply(reply)
        } else {
            let codeStr = d["code"] as? String ?? "E_HELPER_REJECTED"
            let errMsg = (d["error"] as? String) ?? (d["message"] as? String) ?? ""
            let retryAfterMs = Self.strictUInt64(d["retry_after_ms"])
            let rpcErr = ControlSocketRPCError(
                id: id,
                action: action,
                code: ControlSocketRPCErrorCode(wireValue: codeStr),
                message: errMsg,
                retryAfterMs: retryAfterMs
            )
            #if CFC_STDIO_TEST_BACKEND
            if let id, let continuation = pendingStdioRequests.removeValue(forKey: id) {
                pendingStdioTimeouts.removeValue(forKey: id)?.cancel()
                continuation.resume(throwing: ControlSocketError.rpcError(rpcErr))
                return
            }
            #endif
            handleUnmatchedRPCError(rpcErr)
        }
    }

    private func handleUnmatchedReply(_ reply: ControlSocketReply) {
        if let dict = reply.dataDictionary() {
            if let msg = dict["message"] as? String, !msg.isEmpty {
                update(\.message, msg)
            }
            if Self.strictBool(dict["authorized"]) == true {
                authorizing = false
                setup.activeEnrollment = false
                if selectedPage == .setup || setup.santaRequestUntil != nil { refreshSetup() }
            }
            if reply.action == "setup", setup.checking {
                if let reportObj = (dict["data"] as? [String: Any]) ?? (dict["report"] as? [String: Any]),
                   let reportData = try? JSONSerialization.data(withJSONObject: reportObj),
                   let report = try? JSONDecoder().decode(SetupReport.self, from: reportData) {
                    setup.report = report
                    setup.failed = false
                    setup.checking = false
                    setup.lastChecked = Date()
                } else if let report = try? reply.decodeData(SetupReport.self) {
                    setup.report = report
                    setup.failed = false
                    setup.checking = false
                    setup.lastChecked = Date()
                }
            }
        }
        if reply.action == "proxy.list",
           let list = try? reply.decodeData(ProxyListResponse.self) {
            update(\.proxyGroups, list.groups)
            proxyStore.groups = list.groups
            proxyStore.listEditable = list.editable
            proxyStore.listReadonlyReason = list.readonlyReason
            proxyStore.listEntryGroup = list.entryGroup
            proxyError = nil
        }
    }

    private func handleUnmatchedRPCError(_ rpcErr: ControlSocketRPCError) {
        let proxyErr = ProxyRpcError(
            codeString: rpcErr.code.wireValue,
            message: rpcErr.message,
            retryAfterMs: rpcErr.retryAfterMs
        )
        let displayMsg = rpcErr.message.isEmpty ? proxyErr.localizedDescription : rpcErr.message
        update(\.message, displayMsg)
        if let action = rpcErr.action, action.hasPrefix("proxy.") {
            proxyError = proxyErr.localizedDescription
            resetProxyLoadingState()
        }
        if rpcErr.action == "setup" {
            setup.failed = true
            setup.checking = false
        }
        let isAuthAction = rpcErr.action == "authorize"
            || rpcErr.action == "auto-authorize"
            || rpcErr.action == "santa"
            || rpcErr.action == "launch"
        if authorizing || isAuthAction {
            setup.santaRequestUntil = nil
            if authorizing { setup.authorizationError = displayMsg }
            setup.activeEnrollment = false
            authorizing = false
            pendingTarget = nil
        }
    }

    // MARK: - Authenticated Async RPC Helpers (§10.2, §10.3, §10.4)

    func request(
        _ action: String,
        payload: [String: Any] = [:],
        timeout: TimeInterval? = nil
    ) async throws -> ControlSocketReply {
        let defaultTimeout: TimeInterval = (
            action == "proxy.import_preview"
                || action == "proxy.import_commit"
                || action == "proxy.cm_import"
                || action == "proxy.rollback"
                || action == "chain.import"
                || action == "chain.import_mihomo_yaml"
                || action == "policy_packs.apply"
        )
            ? 15.0
            : (action == "chain.probe"
                ? 20.0
                : (action == "ip_hygiene.probe_geo_drift" ? 25.0 : ControlSocketConstants.defaultRequestTimeout))
        let effectiveTimeout = timeout ?? defaultTimeout
        if usesControlSocket {
            guard let client = controlClient, client.isConnected else {
                throw ControlSocketError.notConnected
            }
            return try await client.request(action: action, payload: payload, timeout: effectiveTimeout)
        }
        #if CFC_STDIO_TEST_BACKEND
        return try await requestViaStdio(action: action, payload: payload, timeout: effectiveTimeout)
        #else
        throw ControlSocketError.notConnected
        #endif
    }

    func requestDecodable<T: Decodable>(
        _ type: T.Type,
        action: String,
        payload: [String: Any] = [:],
        timeout: TimeInterval? = nil,
        decoder: JSONDecoder = JSONDecoder()
    ) async throws -> T {
        let reply = try await request(action, payload: payload, timeout: timeout)
        return try reply.decodeData(type, decoder: decoder)
    }

    @discardableResult
    func refreshProxyList() async throws -> ProxyListResponse {
        let reply = try await proxyRequest("proxy.list")
        let response = try reply.decodeData(ProxyListResponse.self)
        update(\.proxyGroups, response.groups)
        proxyStore.groups = response.groups
        proxyStore.listEditable = response.editable
        proxyStore.listReadonlyReason = response.readonlyReason
        proxyStore.listEntryGroup = response.entryGroup
        proxyStore.syncStatusMetadata(
            generation: response.generation,
            groupsRevision: response.groupsRevision,
            mode: reply.dataDictionary()?["mode"] != nil ? response.mode : nil,
            entryGroup: response.entryGroup
        )
        return response
    }

    @discardableResult
    func setProxyMode(
        _ mode: ProxyModeKind,
        acknowledgeExperimental: Bool = false
    ) async throws -> ProxySetModeResult {
        let payload: [String: Any] = [
            "expected_generation": currentProxyGeneration,
            "mode": mode.rawValue,
            "acknowledge_experimental": acknowledgeExperimental
        ]
        let reply = try await proxyRequest("proxy.set_mode", payload: payload)
        let result = try reply.decodeData(ProxySetModeResult.self)
        proxyStore.syncStatusMetadata(
            generation: result.generation,
            groupsRevision: result.groupsRevision,
            mode: result.mode
        )
        return result
    }

    @discardableResult
    func selectProxyNode(group: String, node: String) async throws -> ProxySelectResult {
        let payload: [String: Any] = [
            "expected_generation": currentProxyGeneration,
            "group": group,
            "node": node
        ]
        let reply = try await proxyRequest("proxy.select", payload: payload)
        let result = try reply.decodeData(ProxySelectResult.self)
        if let idx = proxyGroups.firstIndex(where: { $0.name == result.group }) {
            proxyGroups[idx].current = result.node
        }
        if let idx = proxyStore.groups.firstIndex(where: { $0.name == result.group }) {
            proxyStore.groups[idx].current = result.node
        }
        proxyStore.syncStatusMetadata(
            generation: result.generation,
            groupsRevision: result.groupsRevision,
            entryGroup: result.group,
            activeLeaf: result.node,
            selectionMode: result.selectionMode
        )
        return result
    }

    @discardableResult
    func probeProxyDelay(node: String) async throws -> ProxyProbeDelayResult {
        let reply = try await proxyRequest("proxy.probe_delay", payload: ["node": node])
        return try reply.decodeData(ProxyProbeDelayResult.self)
    }

    @discardableResult
    func trustProxyFailover(expectedDigest: String) async throws -> ProxyFailoverMutationResult {
        let payload: [String: Any] = [
            "expected_generation": currentProxyGeneration,
            "expected_digest": expectedDigest
        ]
        let reply = try await proxyRequest("proxy.trust_failover", payload: payload)
        let result = try reply.decodeData(ProxyFailoverMutationResult.self)
        proxyStore.syncStatusMetadata(generation: result.generation, failover: result.failover)
        return result
    }

    @discardableResult
    func revokeProxyFailoverTrust() async throws -> ProxyFailoverMutationResult {
        let payload: [String: Any] = [
            "expected_generation": currentProxyGeneration
        ]
        let reply = try await proxyRequest("proxy.revoke_failover_trust", payload: payload)
        let result = try reply.decodeData(ProxyFailoverMutationResult.self)
        proxyStore.syncStatusMetadata(generation: result.generation, failover: result.failover)
        return result
    }

    func importProxyPreview(
        sourceKind: ProxyImportSourceKind,
        rawData: Data?,
        bootstrapDns: ProxyBootstrapDnsSelection,
        entryGroup: String? = nil
    ) async throws -> ProxyImportPreview {
        var payload: [String: Any] = [
            "source_kind": sourceKind.rawValue,
            "bootstrap_dns": bootstrapDns.wirePayload()
        ]
        if let rawData {
            guard rawData.count <= ProxyStore.maxImportInputBytes else {
                let err = ProxyRpcError(code: .frameTooLarge)
                proxyError = err.localizedDescription
                throw err
            }
            payload["content_base64"] = rawData.base64EncodedString()
        } else if sourceKind != .vergeOneShot {
            let err = ProxyRpcError(code: .invalidNode, message: "请先选择本地 YAML 文件或粘贴节点链接。")
            proxyError = err.localizedDescription
            throw err
        }
        if let entryGroup, !entryGroup.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            payload["entry_group"] = entryGroup.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        let reply = try await proxyRequest("proxy.import_preview", payload: payload, timeout: 15.0)
        return try reply.decodeData(ProxyImportPreview.self)
    }

    @discardableResult
    func importProxyCommit(preview: ProxyImportPreview) async throws -> ProxyImportCommitResult {
        let payload: [String: Any] = [
            "expected_generation": currentProxyGeneration,
            "preview_token": preview.previewToken,
            "expected_digest": preview.configDigestV2
        ]
        let reply = try await proxyRequest("proxy.import_commit", payload: payload, timeout: 15.0)
        let result = try reply.decodeData(ProxyImportCommitResult.self)
        proxyStore.syncStatusMetadata(
            generation: result.generation,
            groupsRevision: result.groupsRevision,
            builtinConfigured: true,
            entryGroup: result.snapshot.entryGroup.isEmpty ? nil : result.snapshot.entryGroup
        )
        return result
    }

    func fetchProxyRollbackInfo() async throws -> ProxyRollbackInfo {
        let reply = try await proxyRequest("proxy.rollback_info")
        let info = try reply.decodeData(ProxyRollbackInfo.self)
        proxyStore.rollbackInfo = info
        return info
    }

    @discardableResult
    func rollbackProxyConfig(snapshot: ProxySnapshotMetadata) async throws -> ProxyRollbackResult {
        let payload: [String: Any] = [
            "expected_generation": currentProxyGeneration,
            "snapshot_id": snapshot.snapshotId,
            "expected_digest": snapshot.digestV2
        ]
        let reply = try await proxyRequest("proxy.rollback", payload: payload, timeout: 15.0)
        let result = try reply.decodeData(ProxyRollbackResult.self)
        proxyStore.syncStatusMetadata(
            generation: result.generation,
            groupsRevision: result.groupsRevision,
            builtinConfigured: true,
            entryGroup: result.snapshot.entryGroup.isEmpty ? nil : result.snapshot.entryGroup
        )
        return result
    }

    private func proxyRequest(
        _ action: String,
        payload: [String: Any] = [:],
        timeout: TimeInterval? = nil
    ) async throws -> ControlSocketReply {
        activeProxyRPCs += 1
        proxyLoading = true
        defer {
            activeProxyRPCs = max(0, activeProxyRPCs - 1)
            proxyLoading = activeProxyRPCs > 0
        }
        do {
            let reply = try await request(action, payload: payload, timeout: timeout)
            proxyError = nil
            if action == "proxy.list", let decoded = try? reply.decodeData(ProxyListResponse.self) {
                update(\.proxyGroups, decoded.groups)
            } else if action == "proxy.select", let decoded = try? reply.decodeData(ProxySelectResult.self) {
                if let idx = proxyGroups.firstIndex(where: { $0.name == decoded.group }) {
                    proxyGroups[idx].current = decoded.node
                }
            }
            return reply
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            let rpcErr = normalizeProxyError(error)
            proxyError = rpcErr.localizedDescription
            throw rpcErr
        }
    }

    private func proxyRPC(
        _ action: String,
        payload: [String: Any] = [:],
        timeout: TimeInterval? = nil
    ) async throws -> [String: Any] {
        let reply = try await proxyRequest(action, payload: payload, timeout: timeout)
        return reply.dataDictionary() ?? [:]
    }

    private func normalizeProxyError(_ error: Error) -> ProxyRpcError {
        if let proxyErr = error as? ProxyRpcError {
            return proxyErr
        }
        if case let ControlSocketError.rpcError(rpcErr) = error {
            return ProxyRpcError(
                codeString: rpcErr.code.wireValue,
                message: rpcErr.message,
                retryAfterMs: rpcErr.retryAfterMs
            )
        }
        if let rpcErr = error as? ControlSocketRPCError {
            return ProxyRpcError(
                codeString: rpcErr.code.wireValue,
                message: rpcErr.message,
                retryAfterMs: rpcErr.retryAfterMs
            )
        }
        return ProxyRpcError.from(error)
    }

    private func resetProxyLoadingState() {
        activeProxyRPCs = 0
        proxyLoading = false
    }

    #if CFC_STDIO_TEST_BACKEND
    private func requestViaStdio(
        action: String,
        payload: [String: Any],
        timeout: TimeInterval
    ) async throws -> ControlSocketReply {
        guard process?.isRunning == true, let writeHandle = input?.fileHandleForWriting else {
            throw ControlSocketError.notConnected
        }
        nextStdioRequestID &+= 1
        if nextStdioRequestID <= 1 { nextStdioRequestID = 2 }
        let reqID = nextStdioRequestID
        var command = payload
        command["v"] = ControlSocketConstants.protocolVersion
        command["id"] = reqID
        command["action"] = action
        guard JSONSerialization.isValidJSONObject(command),
              var data = try? JSONSerialization.data(withJSONObject: command)
        else {
            throw ControlSocketError.invalidPayload("invalid JSON payload for action \(action)")
        }
        let isLargeAction = action == "proxy.import_preview"
            || action == "proxy.cm_import"
            || action == "traffic.set_policy"
            || action == "chain.import"
            || action == "chain.import_mihomo_yaml"
            || action == "policy_packs.apply"
        let limit = isLargeAction
            ? ControlSocketConstants.maxImportPreviewRequestLineBytes
            : ControlSocketConstants.maxNormalRequestLineBytes
        guard data.count <= limit else {
            throw ControlSocketError.frameTooLarge(byteCount: data.count, limit: limit)
        }
        data.append(10)

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                pendingStdioRequests[reqID] = continuation
                let timeoutTask = Task { @MainActor [weak self] in
                    let ns = UInt64(max(0.1, timeout) * 1_000_000_000.0)
                    try? await Task.sleep(nanoseconds: ns)
                    guard !Task.isCancelled, let self,
                          let pending = self.pendingStdioRequests.removeValue(forKey: reqID)
                    else { return }
                    self.pendingStdioTimeouts.removeValue(forKey: reqID)
                    pending.resume(
                        throwing: ControlSocketError.requestTimedOut(id: reqID, action: action, timeout: timeout)
                    )
                }
                pendingStdioTimeouts[reqID] = timeoutTask
                do {
                    try writeHandle.write(contentsOf: data)
                } catch {
                    timeoutTask.cancel()
                    pendingStdioTimeouts.removeValue(forKey: reqID)
                    if let pending = pendingStdioRequests.removeValue(forKey: reqID) {
                        pending.resume(throwing: ControlSocketError.disconnected(error.localizedDescription))
                    }
                }
            }
        } onCancel: {
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.pendingStdioTimeouts.removeValue(forKey: reqID)?.cancel()
                if let pending = self.pendingStdioRequests.removeValue(forKey: reqID) {
                    pending.resume(throwing: CancellationError())
                }
            }
        }
    }

    private func failPendingStdioRequests(_ error: Error) {
        let timeouts = Array(pendingStdioTimeouts.values)
        pendingStdioTimeouts.removeAll()
        for task in timeouts { task.cancel() }
        let continuations = Array(pendingStdioRequests.values)
        pendingStdioRequests.removeAll()
        for continuation in continuations { continuation.resume(throwing: error) }
    }
    #endif

    private static func strictBool(_ value: Any?) -> Bool? {
        guard let num = value as? NSNumber else { return nil }
        guard CFGetTypeID(num) == CFBooleanGetTypeID() else { return nil }
        return num.boolValue
    }

    private static func strictUInt64(_ value: Any?) -> UInt64? {
        guard let num = value as? NSNumber else { return nil }
        guard CFGetTypeID(num) != CFBooleanGetTypeID() else { return nil }
        if let dec = num as? NSDecimalNumber {
            var raw = dec.decimalValue
            guard !raw.isNaN else { return nil }
            var rounded = Decimal()
            NSDecimalRound(&rounded, &raw, 0, .plain)
            guard rounded == raw else { return nil }
            return UInt64(dec.stringValue)
        }
        if CFNumberIsFloatType(num) {
            return UInt64(exactly: num.doubleValue)
        }
        switch UInt8(bitPattern: num.objCType.pointee) {
        case UInt8(ascii: "C"), UInt8(ascii: "S"), UInt8(ascii: "I"), UInt8(ascii: "L"), UInt8(ascii: "Q"):
            return num.uint64Value
        default:
            return UInt64(exactly: num.int64Value)
        }
    }

    private static func encodeJSONFragment(_ value: Any) -> Data? {
        if JSONSerialization.isValidJSONObject(value) {
            return try? JSONSerialization.data(withJSONObject: value, options: [])
        }
        guard let wrapped = try? JSONSerialization.data(withJSONObject: [value], options: []),
              wrapped.count >= 2, wrapped.first == 0x5B, wrapped.last == 0x5D
        else { return nil }
        return wrapped.subdata(in: 1..<(wrapped.count - 1))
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
        guard let target = pendingTarget, isBackendRunning, !fatal else { return }
        if target == "code" {
            guard !authorizing else { return }
            if !firewall {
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
        if pid > 0, firewall,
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
        if !firewall {
            if !authorizing { send("authorize") }
        } else if ready {
            pendingTarget = nil
            send("launch", target: target)
        } else {
            message = manual ? "已请求启动；请先在控制台解除手动断网" : "已请求启动；等待应用隔离与代理通过检测"
        }
    }

    func send(_ action: String, target: String? = nil) {
        if action == "block" || action == "santa" { setup.santaRequestUntil = nil }
        guard isBackendRunning else { return }
        if action == "authorize" || action == "santa" || action == "auto-authorize" {
            guard !authorizing else { return }
            setup.authorizationError = ""
            setup.activeEnrollment = action == "santa"
            authorizing = true
        }
        if usesControlSocket {
            guard let client = controlClient else { return }
            do {
                try client.send(action: action, target: target)
            } catch {
                ready = false; authorizing = false
                setup.activeEnrollment = false
                setup.checking = false
                setup.santaRequestUntil = nil
                message = "无法连接网关，受保护应用保持断网"
            }
            return
        }
        #if CFC_STDIO_TEST_BACKEND
        var command: [String: Any] = ["action": action]
        if let target { command["target"] = target }
        guard var data = try? JSONSerialization.data(withJSONObject: command) else { return }
        data.append(10)
        do { try input?.fileHandleForWriting.write(contentsOf: data) }
        catch {
            ready = false; authorizing = false
            setup.activeEnrollment = false
            setup.checking = false
            setup.santaRequestUntil = nil
            message = "无法连接网关，受保护应用保持断网"
        }
        #endif
    }

    func openProxy() {
        selectedPage = .proxy
        showConsole?()
        NSApp.activate(ignoringOtherApps: true)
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

    func stopGatewayAndTerminate() async {
        guard !quitting else { return }
        if usesControlSocket, let client = controlClient, client.isConnected {
            _ = try? await client.request(action: "quit", timeout: 1.5)
        } else {
            send("quit")
        }
        NSApplication.shared.terminate(nil)
    }

    func shutdown() {
        quitting = true
        hasLiveStatus = false
        checks.stop()
        connectTask?.cancel()
        connectTask = nil
        checksTokenTask?.cancel()
        checksTokenTask = nil
        checksInternalPort = nil
        checksInternalToken = nil
        lastStatusForChecks = nil
        resetProxyLoadingState()
        #if CFC_STDIO_TEST_BACKEND
        if usesControlSocket {
            // Closing the UI disconnects console-v2.sock without stopping the resident gateway.
            controlClient?.disconnect()
            controlClient = nil
        } else {
            send("quit")
            output?.fileHandleForReading.readabilityHandler = nil
            try? input?.fileHandleForWriting.close()
            failPendingStdioRequests(ControlSocketError.disconnected("console shutting down"))
        }
        #else
        // Closing the UI disconnects console-v2.sock without stopping the resident gateway.
        controlClient?.disconnect()
        controlClient = nil
        #endif
        proxyStore.resetOnDisconnect()
        trafficStore.setConnected(false)
        slotsStore.setConnected(false)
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
        Window("Claude Monitor", id: "console") {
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
        MenuBarExtra("Claude Monitor", systemImage: model.scopeWarning != nil ? "exclamationmark.shield" : (model.ready ? "checkmark.shield" : "network.slash")) {
            Text(model.legacyGatewayDetected ? "检测到旧版网关（0.6.2）运行中" : (model.ready ? "代理正常 · 防火墙保护已就绪" : "受保护应用联网已阻断"))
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
            Button("停止网关并断网") { Task { await model.stopGatewayAndTerminate() } }
        }
    }
}
