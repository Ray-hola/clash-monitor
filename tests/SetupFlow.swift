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
