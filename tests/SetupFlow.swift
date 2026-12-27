import AppKit

@main struct SetupFlow {
    @MainActor static func wait(_ condition: () -> Bool, line: UInt = #line) async throws {
        for _ in 0..<200 {
            if condition() { return }
            try await Task.sleep(nanoseconds: 25_000_000)
        }
        fatalError("Timed out at line \(line)")
    }

    @MainActor static func main() async throws {
        NSApplication.shared.setActivationPolicy(.prohibited)
        let suite = "local.setup.tests." + UUID().uuidString
        let prefs = UserDefaults(suiteName: suite)!
        defer { prefs.removePersistentDomain(forName: suite) }
        prefs.set(false, forKey: "SetupAcknowledged")
        let fresh = GuardModel(preferences: prefs)
        fresh.setup.runtime = true
        func report(_ santa: String, enrolled: Bool = false) -> SetupReport {
            SetupReport(proxy: "controller", managed: false, cli: "ok", santa: santa,
                        enrolled: enrolled, desktopManaged: false, checks: true)
        }
        for state in ["ready", "service", "extension", "conflict", "untrusted", "unknown"] {
            fresh.setup.report = report(state)
            precondition(!fresh.santaMissing && !fresh.canStartSantaInstall)
        }
        fresh.setup.report = report("missing", enrolled: true)
        precondition(!fresh.canStartSantaInstall && fresh.requiresSanta)
        fresh.setup.report = report("missing")
        precondition(!fresh.firewall && !fresh.ready && fresh.santaMissing && fresh.canStartSantaInstall)
        precondition(fresh.setupItems.pending.contains { $0.id == "santa" && $0.action == .download })
        fresh.setup.failed = true
        precondition(!fresh.canStartSantaInstall)
        fresh.setup.failed = false
        fresh.manual = true
        if CommandLine.arguments[1] == "--test-full" {
            let file = SetupState.bundledSanta!
            precondition(fresh.canStartSantaInstall && fresh.santaStatus.contains("无需下载"))
            precondition(SetupState.verifyInstaller(file))
            precondition(!SetupState.verifyInstaller(file.deletingLastPathComponent().appendingPathComponent("other.pkg")))
            print("PASS Full bundle on first launch without proxy or firewall, verified official installer")
            return
        }
        if CommandLine.arguments[1] == "--test-damaged" {
            precondition(SetupState.bundledSanta != nil)
            fresh.requestSantaInstall()
            try await wait { !fresh.setup.checkingInstaller }
            precondition(fresh.setup.installerNote.contains("未通过验证") && fresh.manual)
            print("PASS modified installer rejected and manual block preserved")
            return
        }
        precondition(SetupState.bundledSanta == nil && !fresh.canStartSantaInstall)
        fresh.manual = false
        fresh.setup.santaRequestUntil = ProcessInfo.processInfo.systemUptime + 60
        fresh.continueSantaInstall()
        precondition(fresh.setup.santaRequestUntil != nil)
        fresh.manual = true
        fresh.continueSantaInstall()
        precondition(fresh.setup.santaRequestUntil == nil)
        fresh.manual = false
        fresh.setup.santaRequestUntil = ProcessInfo.processInfo.systemUptime - 1
        fresh.continueSantaInstall()
        precondition(fresh.setup.santaRequestUntil == nil)

        let log = URL(fileURLWithPath: CommandLine.arguments[1])
        func actions() throws -> [String] {
            try String(contentsOf: log, encoding: .utf8).components(separatedBy: .newlines)
                .filter { !["setup", "update-interval", "quit", ""].contains($0) }
        }

        let model = GuardModel(preferences: prefs)
        model.start()
        try await wait { model.setup.report != nil && model.tun }
        precondition(model.selectedPage == .setup && !model.setup.deferred)
        precondition(model.setupItems.pending.map(\.id) == ["rules"])
        for _ in 1...8 { model.refreshSetup() }
        try await wait { !model.setup.checking }
        var sent = try actions()
        precondition(sent.isEmpty)
        model.send("santa")
        model.send("santa")
        try await wait { !model.authorizing && !model.setup.authorizationError.isEmpty }
        model.refreshSetup()
        try await wait { !model.setup.checking }
        sent = try actions()
        precondition(sent == ["santa"] && !model.setupComplete)
        model.send("santa")
        try await wait { model.setupComplete }
        precondition(model.setupItems.pending.isEmpty && model.setup.deferred)
        model.selectBasic(true)
        precondition(!model.setup.basic)
        model.manual = true
        precondition(!model.setupComplete && model.setupItems.pending.map(\.id) == ["manual"])
        model.refreshSetup()
        try await wait { !model.setup.checking }
        sent = try actions()
        precondition(sent == ["santa", "santa"] && model.manual)
        model.shutdown()

        // A completed setup is remembered even when the user closes the window
        // without pressing the completion button.
        let again = GuardModel(preferences: prefs)
        again.start()
        try await wait { again.setupComplete }
        precondition(again.selectedPage == .protection)
        again.selectedPage = .setup
        again.refreshSetup()
        try await wait { !again.setup.checking }
        sent = try actions()
        precondition(sent == ["santa", "santa", "authorize"])
        again.shutdown()

        prefs.set(false, forKey: "AutoProtectOnLaunch")
        let manual = GuardModel(preferences: prefs)
        manual.start()
        try await wait { manual.setup.report != nil }
        precondition(manual.selectedPage == .protection && !manual.authorizing)
        manual.selectBasic(true)
        precondition(manual.setupItems.pending.map(\.id) == ["firewall"])
        let next = GuardModel(preferences: prefs)
        precondition(next.setup.basic && !next.needsSantaSetup)
        next.setup.runtime = false
        precondition(next.setupItems.pending.map(\.id) == ["python"])
        next.setup.runtime = true
        next.setup.report = SetupReport(proxy: "controller", managed: false, cli: "ok",
                                       santa: "extension", enrolled: false, desktopManaged: true, checks: true)
        precondition(next.requiresSanta && next.needsSantaSetup)
        precondition(next.setupItems.pending.map(\.id) == ["controller", "extension"])
        sent = try actions()
        precondition(sent == ["santa", "santa", "authorize"])
        manual.shutdown()
        print("PASS first launch, cancellation, refresh, enrollment, manual block, relaunch, basic mode and required Santa")
    }
}
