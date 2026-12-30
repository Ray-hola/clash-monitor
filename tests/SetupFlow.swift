import AppKit
import Darwin
import Foundation

@_silgen_name("flock")
private func testPosixFlock(_ fd: Int32, _ operation: Int32) -> Int32

/// Lightweight in-process POSIX `AF_UNIX` mock server speaking NDJSON v2 (`console-v2.sock`).
/// Uses real kernel Unix domain sockets inside a `0o700` temp directory so `ControlSocketClient`
/// exercises genuine Darwin peer auth (`getpeereid`, `LOCAL_PEERPID`, `LOCAL_PEERTOKEN`,
/// `proc_pidpath_audittoken`, `SecCodeCopyGuestWithAttributes`), non-blocking writes, framing,
/// cancellation, session isolation, and `GuardModel` live state transitions.
private final class MockConsoleV2Server: @unchecked Sendable {
    enum Mode: Sendable {
        case normal(tag: String, sendInitialStatusWithAttached: Bool)
        case stallAfterHandshake
        case hangHandshake
        case badGatewayPID(rawJSON: String)
        case oversizeInbound(lineLength: Int)
        case immediateEOF
    }

    struct RecordedRequest: Sendable {
        let id: UInt64
        let action: String
        let rawLine: String
    }

    let socketURL: URL
    private let mode: Mode
    private let lock = NSLock()
    private var listenFD: Int32 = -1
    private var stopAccepting = false
    private var clientFDs: [Int32] = []
    private var stopped = false
    private var recorded: [RecordedRequest] = []
    private var heldClientFDs: [Int32] = []
    private let acceptQueue = DispatchQueue(label: "local.setup.tests.mock-v2.accept", qos: .userInitiated)
    private let acceptGroup = DispatchGroup()
    private let workerGroup = DispatchGroup()

    init(socketURL: URL, mode: Mode = .normal(tag: "s1", sendInitialStatusWithAttached: true)) throws {
        self.socketURL = socketURL
        self.mode = mode
        self.listenFD = try Self.bindUnixListener(at: socketURL)
        startAccepting()
    }

    deinit {
        stop()
    }

    var requests: [RecordedRequest] {
        lock.lock()
        defer { lock.unlock() }
        return recorded
    }

    func stopListeningOnly() {
        lock.lock()
        stopAccepting = true
        let lfd = listenFD
        lock.unlock()
        if lfd >= 0 {
            _ = Darwin.shutdown(lfd, SHUT_RDWR)
        }
        acceptGroup.wait()
        lock.lock()
        let toClose = listenFD
        listenFD = -1
        lock.unlock()
        if toClose >= 0 {
            Darwin.close(toClose)
        }
        _ = Darwin.unlink(socketURL.path)
    }

    func stop() {
        stopListeningOnly()
        lock.lock()
        if stopped {
            lock.unlock()
            return
        }
        stopped = true
        let activeCFDs = clientFDs
        let held = heldClientFDs
        heldClientFDs.removeAll()
        lock.unlock()

        // Only shutdown active worker clientFDs; each worker closes its own FD in defer.
        for cfd in activeCFDs where cfd >= 0 {
            _ = Darwin.shutdown(cfd, SHUT_RDWR)
        }
        // Held FDs have no running worker thread, so safe to close directly.
        for cfd in held where cfd >= 0 {
            _ = Darwin.shutdown(cfd, SHUT_RDWR)
            Darwin.close(cfd)
        }
        workerGroup.wait()
        _ = Darwin.unlink(socketURL.path)
    }

    static func bindUnixListener(at url: URL) throws -> Int32 {
        _ = Darwin.unlink(url.path)
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        precondition(fd >= 0, "socket(AF_UNIX) failed: errno=\(errno)")
        _ = Darwin.fcntl(fd, F_SETFD, FD_CLOEXEC)

        var addr = sockaddr_un()
        let bytes = Array(url.path.utf8)
        let cap = MemoryLayout.size(ofValue: addr.sun_path)
        precondition(bytes.count < cap, "AF_UNIX socket path too long (\(bytes.count) >= \(cap)): \(url.path)")
        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            for (i, b) in bytes.enumerated() { raw[i] = b }
            raw[bytes.count] = 0
        }
        let offset = MemoryLayout<sockaddr_un>.offset(of: \.sun_path)!
        let len = offset + bytes.count + 1
        addr.sun_len = UInt8(len)

        let bindRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sptr in
                Darwin.bind(fd, sptr, socklen_t(len))
            }
        }
        precondition(bindRC == 0, "bind(\(url.path)) failed: errno=\(errno)")
        _ = Darwin.chmod(url.path, mode_t(0o600))
        precondition(Darwin.listen(fd, 16) == 0, "listen failed: errno=\(errno)")
        return fd
    }

    private func startAccepting() {
        let fd = listenFD
        acceptGroup.enter()
        acceptQueue.async { [weak self] in
            defer { self?.acceptGroup.leave() }
            while let self {
                if self.shouldStopAccepting { break }
                var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                let prc = Darwin.poll(&pfd, 1, 20)
                if self.shouldStopAccepting { break }
                if prc <= 0 { continue }
                let clientFD = Darwin.accept(fd, nil, nil)
                if clientFD < 0 {
                    if errno == EINTR || errno == EAGAIN { continue }
                    break
                }
                _ = Darwin.fcntl(clientFD, F_SETFD, FD_CLOEXEC)
                var noSig: Int32 = 1
                _ = Darwin.setsockopt(clientFD, SOL_SOCKET, SO_NOSIGPIPE, &noSig, socklen_t(MemoryLayout<Int32>.size))
                self.trackClient(clientFD)
                self.workerGroup.enter()
                DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                    defer { self?.workerGroup.leave() }
                    self?.serve(clientFD: clientFD)
                }
            }
        }
    }

    private var shouldStopAccepting: Bool {
        lock.lock()
        defer { lock.unlock() }
        return stopAccepting || stopped
    }

    private var isStopped: Bool {
        lock.lock()
        defer { lock.unlock() }
        return stopped
    }

    private func trackClient(_ fd: Int32) {
        lock.lock()
        clientFDs.append(fd)
        lock.unlock()
    }

    private func untrackAndClose(_ fd: Int32) {
        lock.lock()
        let existed = clientFDs.contains(fd)
        clientFDs.removeAll { $0 == fd }
        lock.unlock()
        if existed {
            Darwin.close(fd)
        }
    }

    private func writeRaw(_ fd: Int32, _ text: String) {
        let data = Data(text.utf8)
        data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var off = 0
            while off < raw.count {
                let n = Darwin.write(fd, base.advanced(by: off), raw.count - off)
                if n > 0 { off += n; continue }
                if n < 0 && errno == EINTR { continue }
                return
            }
        }
    }

    private func readLine(fd: Int32, buffer: inout Data) -> String? {
        var tmp = [UInt8](repeating: 0, count: 8192)
        while true {
            if let nl = buffer.firstIndex(of: 0x0A) {
                let line = Data(buffer[..<nl])
                buffer.removeSubrange(...nl)
                return String(data: line, encoding: .utf8)
            }
            let n = tmp.withUnsafeMutableBytes { raw -> Int in
                Darwin.read(fd, raw.baseAddress!, raw.count)
            }
            if n > 0 {
                buffer.append(contentsOf: tmp.prefix(n))
                continue
            }
            if n < 0 && errno == EINTR { continue }
            return nil
        }
    }

    private func serve(clientFD: Int32) {
        var keepOpenForStall = false
        defer {
            if !keepOpenForStall {
                untrackAndClose(clientFD)
            }
        }

        var buf = Data()
        guard let helloLine = readLine(fd: clientFD, buffer: &buf),
              let helloObj = (try? JSONSerialization.jsonObject(with: Data(helloLine.utf8))) as? [String: Any],
              (helloObj["action"] as? String) == "hello"
        else { return }

        let sid = "0123456789abcdef0123456789abcdef"
        let myPID = getpid()

        switch mode {
        case .hangHandshake:
            // Hold open without responding until stopped or client closes.
            var pfd = pollfd(fd: clientFD, events: Int16(POLLIN), revents: 0)
            while !isStopped {
                let rc = Darwin.poll(&pfd, 1, 50)
                if rc > 0 && (pfd.revents & Int16(POLLHUP | POLLERR | POLLNVAL)) != 0 {
                    break
                }
                if rc > 0 {
                    var discard: UInt8 = 0
                    if Darwin.read(clientFD, &discard, 1) <= 0 { break }
                }
            }
            return

        case .badGatewayPID(let rawJSON):
            writeRaw(clientFD, """
            {"v":2,"event":"attached","protocol":2,"id":1,"session_id":"\(sid)","gateway_version":"0.7.0","gateway_pid":\(rawJSON),"experimental_builtin_allowed":true,"dns_capture_verified":false}
            \n
            """.replacingOccurrences(of: "\n\n", with: "\n"))
            return

        case .immediateEOF:
            writeRaw(clientFD, """
            {"v":2,"event":"attached","protocol":2,"id":1,"session_id":"\(sid)","gateway_version":"0.7.0","gateway_pid":\(myPID),"experimental_builtin_allowed":true,"dns_capture_verified":false}\n
            """)
            return

        case .oversizeInbound(let lineLength):
            writeRaw(clientFD, """
            {"v":2,"event":"attached","protocol":2,"id":1,"session_id":"\(sid)","gateway_version":"0.7.0","gateway_pid":\(myPID),"experimental_builtin_allowed":true,"dns_capture_verified":false}\n
            """)
            let pad = String(repeating: "x", count: lineLength)
            writeRaw(clientFD, "{\"v\":2,\"event\":\"info\",\"message\":\"\(pad)\"}\n")
            usleep(100_000)
            return

        case .stallAfterHandshake:
            writeRaw(clientFD, """
            {"v":2,"event":"attached","protocol":2,"id":1,"session_id":"\(sid)","gateway_version":"0.7.0","gateway_pid":\(myPID),"experimental_builtin_allowed":true,"dns_capture_verified":false}\n
            """)
            // Shrink server receive buffer and stop reading so client's write buffer saturates immediately.
            var smallBuf: Int32 = 4096
            _ = Darwin.setsockopt(clientFD, SOL_SOCKET, SO_RCVBUF, &smallBuf, socklen_t(MemoryLayout<Int32>.size))
            lock.lock()
            clientFDs.removeAll { $0 == clientFD }
            heldClientFDs.append(clientFD)
            lock.unlock()
            keepOpenForStall = true
            return

        case .normal(let tag, let sendInitialStatus):
            let attachedLine = """
            {"v":2,"event":"attached","protocol":2,"id":1,"session_id":"\(sid)","gateway_version":"0.7.0","gateway_pid":\(myPID),"experimental_builtin_allowed":true,"dns_capture_verified":false}\n
            """
            let statusLine = """
            {"v":2,"event":"status","ready":true,"manual":false,"firewall":true,"tun":true,"vpn":true,"outside_claude":0,"santa":{"enabled":true,"ok":true,"detail":"ok"},"proxy":{"mode":"external_tun","mode_experimental":false,"builtin_available":true,"builtin_configured":false,"dns_capture_verified":false,"generation":42,"groups_revision":1,"controller_ok":true,"upstream_port":7893,"entry_group":"Proxy","active_leaf":"HK-01","active_protocol":"vless","selection_mode":"automatic","backup_summary":"","backup_healthy_count":1,"backup_total_count":2,"leases":{"tun_remaining_ms":10000,"vpn_remaining_ms":30000,"proxy_remaining_ms":10000,"audit_remaining_ms":1500},"pending_checks":[],"failover":{"state":"trusted","group":"Auto","members":["HK-01","JP-01"],"rechecking":false},"config":{"rollback_available":false}}}\n
            """
            if sendInitialStatus {
                // Coalesce into a single write to test strict FIFO (.attached BEFORE .status).
                writeRaw(clientFD, attachedLine + statusLine)
            } else {
                writeRaw(clientFD, attachedLine)
            }

            var lastID: UInt64 = 1
            while let reqLine = readLine(fd: clientFD, buffer: &buf) {
                guard let reqObj = (try? JSONSerialization.jsonObject(with: Data(reqLine.utf8))) as? [String: Any],
                      let reqIDNum = reqObj["id"] as? NSNumber,
                      let action = reqObj["action"] as? String
                else { continue }
                let reqID = reqIDNum.uint64Value
                precondition(reqID > lastID, "non-monotonic request id \(reqID) <= \(lastID)")
                lastID = reqID
                precondition((reqObj["session_id"] as? String) == sid, "session_id mismatch")

                lock.lock()
                recorded.append(RecordedRequest(id: reqID, action: action, rawLine: reqLine))
                lock.unlock()

                switch action {
                case "setup":
                    writeRaw(clientFD, """
                    {"v":2,"event":"setup","report":{"proxy":"ok","managed":false,"cli":"ok","santa":"ready","enrolled":true,"desktopManaged":false,"checks":true,"builtinConfigured":false}}\n
                    """)
                case "issue-checks-token":
                    writeRaw(clientFD, """
                    {"v":2,"event":"reply","id":\(reqID),"action":"issue-checks-token","ok":true,"data":{"internal_port":17899,"token":"tok-abc"}}\n
                    """)
                case "proxy.list":
                    writeRaw(clientFD, """
                    {"v":2,"event":"reply","id":\(reqID),"action":"proxy.list","ok":true,"data":{"editable":true,"entry_group":"Proxy","groups":[{"name":"Proxy","type":"Selector","current":"HK-01","all":["HK-01","JP-01"],"editable":true,"nodes":[{"name":"HK-01","protocol":"vless","delay_ms":35,"alive":true},{"name":"JP-01","protocol":"trojan","delay_ms":60,"alive":true}]}]}}\n
                    """)
                case "proxy.select":
                    let node = reqObj["node"] as? String ?? "HK-01"
                    let group = reqObj["group"] as? String ?? "Proxy"
                    if node == "STALE" {
                        writeRaw(clientFD, """
                        {"v":2,"event":"reply","id":\(reqID),"action":"proxy.select","ok":false,"code":"E_STALE_GENERATION","error":"generation changed"}\n
                        """)
                    } else {
                        writeRaw(clientFD, """
                        {"v":2,"event":"reply","id":\(reqID),"action":"proxy.select","ok":true,"data":{"group":"\(group)","node":"\(node)","generation":43,"groups_revision":2,"selection_mode":"manual"}}\n
                        """)
                    }
                case "proxy.probe_delay":
                    let node = reqObj["node"] as? String ?? "HK-01"
                    writeRaw(clientFD, """
                    {"v":2,"event":"reply","id":\(reqID),"action":"proxy.probe_delay","ok":true,"data":{"node":"\(node)","test_url":"https://cp.cloudflare.com/generate_204","delay_ms":42,"probed_at_ns":1700000000000,"cooldown_ms":3000}}\n
                    """)
                case "proxy.import_preview":
                    // Verify `.withoutEscapingSlashes` preserved unescaped `/` in base64.
                    precondition(!reqLine.contains("\\/"), "JSON escaped forward slash in base64 payload")
                    let b64 = reqObj["content_base64"] as? String ?? ""
                    precondition(Data(base64Encoded: b64)?.count ?? 0 >= 24 * 1024, "expected large base64 payload")
                    writeRaw(clientFD, """
                    {"v":2,"event":"reply","id":\(reqID),"action":"proxy.import_preview","ok":true,"data":{"preview_token":"prev-123","source_kind":"local_yaml","config_digest_v2":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","entry_group":"BuiltinProxy","bootstrap_dns_policy":"explicit_bootstrap_dns","bootstrap_nameservers":["https://1.1.1.1/dns-query"],"proxies":[{"name":"HK-01","protocol":"vless","server_hint":"1.1.1.1:443","host_kind":"ip","network":"tcp","tls":true,"has_reality":false}],"groups":[{"name":"BuiltinProxy","group_type":"select","members":["HK-01"]}],"diagnostics":{"accepted_proxies":[],"rejected_proxies":[],"accepted_groups":[],"rejected_groups":[],"stripped_fields":[],"requires_bootstrap_dns":false},"ttl_secs":120,"expires_at_ns":999999999}}\n
                    """)
                case "echo-session":
                    writeRaw(clientFD, """
                    {"v":2,"event":"reply","id":\(reqID),"action":"echo-session","ok":true,"data":{"tag":"\(tag)","id":\(reqID)}}\n
                    """)
                case "hold":
                    // Deliberately hold reply, then push a late reply + status lines to test cross-session isolation.
                    usleep(120_000)
                    writeRaw(clientFD, """
                    {"v":2,"event":"status","ready":false,"manual":true,"firewall":false,"tun":false,"vpn":false}\n{"v":2,"event":"reply","id":\(reqID),"action":"hold","ok":true,"data":{"tag":"stale-\(tag)"}}\n
                    """)
                default:
                    writeRaw(clientFD, """
                    {"v":2,"event":"reply","id":\(reqID),"action":"\(action)","ok":true,"data":{}}\n
                    """)
                }
            }
        }
    }
}

@main struct SetupFlow {
    @MainActor static func wait(_ condition: () -> Bool, line: UInt = #line) async throws {
        for _ in 0..<200 {
            if condition() { return }
            try await Task.sleep(nanoseconds: 25_000_000)
        }
        fatalError("Timed out at line \(line)")
    }

    static func makePrivateTempDir() throws -> URL {
        let shortName = "cm" + String(UUID().uuidString.prefix(8).lowercased())
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(shortName, isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        precondition(Darwin.chmod(dir.path, mode_t(0o700)) == 0)
        return dir
    }

    static func makeTestConfig(
        supportDir: URL,
        spawnIfUnavailable: Bool = false,
        verifyCodeSignature: Bool = true
    ) -> ControlSocketConfiguration {
        let selfPath = ControlSocketClient.currentExecutablePath()!
        return ControlSocketConfiguration(
            supportDirectory: supportDir,
            consoleVersion: "0.7.0",
            spawnIfUnavailable: spawnIfUnavailable,
            allowedPeerExecutablePaths: [selfPath],
            verifyPeerCodeSignature: verifyCodeSignature,
            connectTimeout: 2.0,
            handshakeTimeout: 1.5,
            retryInterval: 0.02,
            defaultRequestTimeout: 2.0
        )
    }

    static func acquireGuardLock(in dir: URL) -> Int32 {
        let lockPath = dir.appendingPathComponent(ControlSocketConstants.guardLockName).path
        let fd = Darwin.open(lockPath, O_CREAT | O_NOFOLLOW | O_RDWR | O_CLOEXEC, mode_t(0o600))
        precondition(fd >= 0, "open(guard.lock) failed: errno=\(errno)")
        precondition(testPosixFlock(fd, LOCK_EX | LOCK_NB) == 0, "flock(guard.lock) failed: errno=\(errno)")
        return fd
    }

    @MainActor static func verifyControlSocketAndGuardModelLive() async throws {
        // 1. Live GuardModel over real AF_UNIX console-v2.sock:
        //    - Darwin peer auth (getpeereid + LOCAL_PEERPID + LOCAL_PEERTOKEN + proc_pidpath_audittoken + SecCode)
        //    - Strict FIFO ordering (.attached before coalesced .status)
        //    - Non-blocking @MainActor send()
        //    - proxy.list, proxy.select (+ E_STALE_GENERATION), proxy.probe_delay, large >32 KiB proxy.import_preview
        do {
            let dir = try makePrivateTempDir()
            defer { try? FileManager.default.removeItem(at: dir) }
            let config = makeTestConfig(supportDir: dir)
            let server = try MockConsoleV2Server(socketURL: config.consoleV2SocketURL)
            defer { server.stop() }

            // Direct ControlSocketClient FIFO & peer auth check.
            var eventOrder: [String] = []
            let directClient = ControlSocketClient(configuration: config) { event in
                switch event {
                case .attached: eventOrder.append("attached")
                case .status: eventOrder.append("status")
                case .disconnected: eventOrder.append("disconnected")
                default: break
                }
            }
            let attached = try await directClient.connect()
            precondition(attached.protocolVersion == 2 && attached.gatewayVersion == "0.7.0")
            precondition(attached.gatewayPID == getpid())
            precondition(attached.peer.uid == getuid() && attached.peer.gid == getgid() && attached.peer.pid == getpid())
            precondition(attached.peer.executablePath == ControlSocketClient.currentExecutablePath())
            try await wait { eventOrder.count >= 2 }
            precondition(eventOrder[0] == "attached" && eventOrder[1] == "status",
                         "expected attached strictly before status, got \(eventOrder)")

            // Normal frame cap enforcement (>8 KiB rejected before wire write).
            do {
                _ = try await directClient.request(
                    action: "proxy.select",
                    payload: ["group": "Proxy", "node": String(repeating: "A", count: 9000)]
                )
                fatalError("expected frameTooLarge for >8 KiB normal request")
            } catch ControlSocketError.frameTooLarge {
                // expected
            }

            // Large >32 KiB payload with many '/' in base64 (0xFF bytes encode as "////") over O_NONBLOCK socket.
            let slashHeavy = Data(repeating: 0xFF, count: 32 * 1024)
            let previewReply = try await directClient.request(
                action: "proxy.import_preview",
                payload: [
                    "source_kind": "local_yaml",
                    "content_base64": slashHeavy.base64EncodedString(),
                    "bootstrap_dns": ["policy": "explicit_bootstrap_dns", "nameservers": ["https://1.1.1.1/dns-query"]]
                ]
            )
            let decodedPreview = try previewReply.decodeData(ProxyImportPreview.self)
            precondition(decodedPreview.previewToken == "prev-123" && decodedPreview.proxies.count == 1)

            // Non-blocking send() and sendAsync().
            try directClient.send(action: "block")
            try await directClient.sendAsync(action: "resume")
            try await wait { server.requests.contains { $0.action == "resume" } }
            directClient.disconnect()
            try await wait { eventOrder.last == "disconnected" }

            // Live GuardModel driven exclusively by ControlSocketClient (zero Python!).
            let suite = "local.setup.tests.v2." + UUID().uuidString
            let prefs = UserDefaults(suiteName: suite)!
            defer { prefs.removePersistentDomain(forName: suite) }
            prefs.set(true, forKey: "SetupAcknowledged")
            prefs.set(false, forKey: "AutoProtectOnLaunch")

            let model = GuardModel(preferences: prefs, controlSocketConfiguration: config)
            model.start()
            try await wait { model.ready && model.proxyStatus?.activeLeaf == "HK-01" && model.setup.report != nil }
            precondition(!model.fatal && !model.legacyGatewayDetected && model.serviceVersion == "0.7.0")
            precondition(model.servicePID == Int(getpid()))

            let list = try await model.refreshProxyList()
            precondition(list.groups.count == 1 && list.groups[0].current == "HK-01")
            let sel = try await model.selectProxyNode(group: "Proxy", node: "JP-01")
            precondition(sel.node == "JP-01" && model.proxyGroups.first?.current == "JP-01")
            let probe = try await model.probeProxyDelay(node: "JP-01")
            precondition(probe.node == "JP-01" && probe.delayMs == 42 && probe.cooldownMs == 3000)
            let prev = try await model.importProxyPreview(
                sourceKind: .localYaml,
                rawData: slashHeavy,
                bootstrapDns: .explicitBootstrapDns(nameservers: ["https://1.1.1.1/dns-query"])
            )
            precondition(prev.previewToken == "prev-123" && prev.proxies.count == 1)

            // Structured RPC error propagates to model.proxyError.
            do {
                _ = try await model.selectProxyNode(group: "Proxy", node: "STALE")
                fatalError("expected E_STALE_GENERATION")
            } catch let err as ProxyRpcError {
                precondition(err.code == .staleGeneration)
                precondition(model.proxyError != nil)
            }

            // Non-blocking @MainActor send().
            model.send("block")
            try await wait { server.requests.contains { $0.action == "block" } }
            model.shutdown()
        }

        // 2. Stalled peer write + non-blocking send() + disconnect() deadlock regression (P0-1, P0-2, P1-1).
        do {
            let dir = try makePrivateTempDir()
            defer { try? FileManager.default.removeItem(at: dir) }
            let config = makeTestConfig(supportDir: dir)
            let server = try MockConsoleV2Server(socketURL: config.consoleV2SocketURL, mode: .stallAfterHandshake)
            defer { server.stop() }

            let client = ControlSocketClient(configuration: config)
            _ = try await client.connect()

            // Enqueue a 256 KiB preview write that exceeds Darwin's 8 KiB Unix socket buffer and blocks in poll(POLLOUT).
            let bigPayload = Data(repeating: 0xAB, count: 192 * 1024).base64EncodedString()
            let stalledTask = Task {
                try await client.request(action: "proxy.import_preview", payload: ["content_base64": bigPayload], timeout: 5.0)
            }
            try await Task.sleep(nanoseconds: 80_000_000)

            // send() from @MainActor MUST return immediately (not block behind stalled writeQueue).
            let sendStart = ProcessInfo.processInfo.systemUptime
            try client.send(action: "block")
            let sendElapsed = ProcessInfo.processInfo.systemUptime - sendStart
            precondition(sendElapsed < 0.2, "MainActor send() blocked for \(sendElapsed)s behind stalled write")

            // disconnect() from @MainActor MUST unblock the stalled writer immediately without deadlocking!
            let discStart = ProcessInfo.processInfo.systemUptime
            client.disconnect()
            let discElapsed = ProcessInfo.processInfo.systemUptime - discStart
            precondition(discElapsed < 0.2, "disconnect() stalled/deadlocked for \(discElapsed)s")

            do {
                _ = try await stalledTask.value
                fatalError("expected stalled request to fail on disconnect")
            } catch {
                // Expected disconnected error.
            }
        }

        // 3. connect() cancellation & concurrent disconnect() during hung handshake (P1-3).
        do {
            let dir = try makePrivateTempDir()
            defer { try? FileManager.default.removeItem(at: dir) }
            let config = makeTestConfig(supportDir: dir)
            let server = try MockConsoleV2Server(socketURL: config.consoleV2SocketURL, mode: .hangHandshake)
            defer { server.stop() }

            var gotAttached = false
            let client = ControlSocketClient(configuration: config) { event in
                if case .attached = event { gotAttached = true }
            }
            let start = ProcessInfo.processInfo.systemUptime
            let connectTask = Task { try await client.connect() }
            try await Task.sleep(nanoseconds: 60_000_000)
            connectTask.cancel()
            do {
                _ = try await connectTask.value
                fatalError("expected CancellationError")
            } catch is CancellationError {
                // expected
            }
            let elapsed = ProcessInfo.processInfo.systemUptime - start
            precondition(elapsed < 0.6, "cancelled connect() took too long: \(elapsed)s")
            precondition(!client.isConnected && !gotAttached)

            // Also test disconnect() interrupting an in-flight connect().
            let client2 = ControlSocketClient(configuration: config) { event in
                if case .attached = event { gotAttached = true }
            }
            let start2 = ProcessInfo.processInfo.systemUptime
            let connectTask2 = Task { try await client2.connect() }
            try await Task.sleep(nanoseconds: 60_000_000)
            client2.disconnect()
            do {
                _ = try await connectTask2.value
                fatalError("expected disconnect error during connect")
            } catch ControlSocketError.disconnected {
                // expected
            }
            let elapsed2 = ProcessInfo.processInfo.systemUptime - start2
            precondition(elapsed2 < 0.6, "disconnected connect() took too long: \(elapsed2)s")
            precondition(!client2.isConnected && !gotAttached)
        }

        // 4. Cross-session reconnect isolation & request ID collision defense (P1-4).
        do {
            let dir = try makePrivateTempDir()
            defer { try? FileManager.default.removeItem(at: dir) }
            let config = makeTestConfig(supportDir: dir)
            let server1 = try MockConsoleV2Server(
                socketURL: config.consoleV2SocketURL,
                mode: .normal(tag: "session1", sendInitialStatusWithAttached: false)
            )
            defer { server1.stop() }

            var events: [String] = []
            let client = ControlSocketClient(configuration: config) { event in
                switch event {
                case .attached: events.append("attached")
                case .status: events.append("status")
                case .disconnected: events.append("disconnected")
                default: break
                }
            }
            _ = try await client.connect()
            let holdTask = Task { try await client.request(action: "hold", timeout: 2.0) }
            try await wait { server1.requests.contains { $0.action == "hold" } }

            // Disconnect session 1 before holdTask completes, stop server1's listener (keeping its accepted
            // clientFD alive so its delayed status+reply actually write into Session 1's socket!), then bind server2.
            client.disconnect()
            try await wait { events.contains("disconnected") }
            server1.stopListeningOnly()

            let server2 = try MockConsoleV2Server(
                socketURL: config.consoleV2SocketURL,
                mode: .normal(tag: "session2", sendInitialStatusWithAttached: false)
            )
            defer { server2.stop() }

            _ = try await client.connect()
            // Session 2's first request also gets id=2; cancelling Session 1's holdTask must NOT hijack it!
            let s2Task = Task { try await client.request(action: "echo-session", timeout: 2.0) }
            holdTask.cancel()
            _ = try? await holdTask.value
            let s2Reply = try await s2Task.value
            precondition(s2Reply.dataDictionary()?["tag"] as? String == "session2")
            // Verify zero stale `.status` events leaked from session 1's late write!
            try await Task.sleep(nanoseconds: 150_000_000)
            precondition(!events.contains("status"), "stale status leaked across disconnect: \(events)")
            client.disconnect()
        }

        // 5. guard.lock + console-v1.sock: active legacy 0.6.2 UI handling, stale socket non-false-positive,
        //    regular file non-false-positive, and concurrent startup race (P1-5).
        do {
            // 5a: Active legacy 0.6.2 gateway (guard.lock held + actively listening console-v1.sock).
            let dirA = try makePrivateTempDir()
            defer { try? FileManager.default.removeItem(at: dirA) }
            let lockFD = acquireGuardLock(in: dirA)
            defer { Darwin.close(lockFD) }
            let v1URL = dirA.appendingPathComponent(ControlSocketConstants.consoleV1SocketName)
            let v1ListenFD = try MockConsoleV2Server.bindUnixListener(at: v1URL)
            defer { Darwin.close(v1ListenFD) }

            let suite = "local.setup.tests.legacy." + UUID().uuidString
            let prefs = UserDefaults(suiteName: suite)!
            defer { prefs.removePersistentDomain(forName: suite) }
            let model = GuardModel(preferences: prefs, controlSocketConfiguration: makeTestConfig(supportDir: dirA))
            model.start()
            try await wait { model.legacyGatewayDetected && model.fatal }
            precondition(model.legacyGatewayInfo?.legacySocketPath == v1URL.path)
            precondition(model.scopeWarning?.contains("0.6.2") == true)
            model.shutdown()

            // 5b: Stale console-v1.sock (ECONNREFUSED) MUST NOT false-positive legacyGatewayDetected.
            let dirB = try makePrivateTempDir()
            defer { try? FileManager.default.removeItem(at: dirB) }
            let lockFDB = acquireGuardLock(in: dirB)
            defer { Darwin.close(lockFDB) }
            let staleV1 = dirB.appendingPathComponent(ControlSocketConstants.consoleV1SocketName)
            let tmpListen = try MockConsoleV2Server.bindUnixListener(at: staleV1)
            Darwin.close(tmpListen) // Leave stale socket file on disk (no active listener!).

            let cfgB = makeTestConfig(supportDir: dirB)
            var serverB: MockConsoleV2Server?
            defer { serverB?.stop() }
            DispatchQueue.global().asyncAfter(deadline: .now() + 0.12) {
                serverB = try? MockConsoleV2Server(socketURL: cfgB.consoleV2SocketURL)
            }
            let clientB = ControlSocketClient(configuration: cfgB)
            let attachedB = try await clientB.connect()
            precondition(attachedB.gatewayVersion == "0.7.0")
            clientB.disconnect()

            // 5c: Stray regular file named console-v1.sock MUST NOT false-positive legacyGatewayDetected.
            let dirC = try makePrivateTempDir()
            defer { try? FileManager.default.removeItem(at: dirC) }
            let lockFDC = acquireGuardLock(in: dirC)
            defer { Darwin.close(lockFDC) }
            try Data("not-a-socket".utf8).write(to: dirC.appendingPathComponent(ControlSocketConstants.consoleV1SocketName))

            let cfgC = makeTestConfig(supportDir: dirC)
            var serverC: MockConsoleV2Server?
            defer { serverC?.stop() }
            DispatchQueue.global().asyncAfter(deadline: .now() + 0.12) {
                serverC = try? MockConsoleV2Server(socketURL: cfgC.consoleV2SocketURL)
            }
            let clientC = ControlSocketClient(configuration: cfgC)
            _ = try await clientC.connect()
            clientC.disconnect()

            // 5d: Concurrent 0.7.0 startup race (spawned gateway exits early while winner holds guard.lock).
            let dirD = try makePrivateTempDir()
            defer { try? FileManager.default.removeItem(at: dirD) }
            let fakeBinary = dirD.appendingPathComponent("cfc-gateway-race")
            // Helper script simulates losing race: waits briefly (while winner locks guard.lock) then exits 1.
            let script = "#!/bin/sh\nsleep 0.05\nexit 1\n"
            try Data(script.utf8).write(to: fakeBinary)
            precondition(Darwin.chmod(fakeBinary.path, mode_t(0o700)) == 0)

            var cfgD = makeTestConfig(supportDir: dirD, spawnIfUnavailable: true)
            cfgD.gatewayExecutableURL = fakeBinary
            cfgD.gatewayArguments = []

            var lockFDD: Int32 = -1
            var serverD: MockConsoleV2Server?
            defer {
                serverD?.stop()
                if lockFDD >= 0 { Darwin.close(lockFDD) }
            }
            // Winner acquires guard.lock 15ms after connect() starts (after spawn), then binds console-v2.sock at 180ms.
            DispatchQueue.global().asyncAfter(deadline: .now() + 0.015) {
                lockFDD = acquireGuardLock(in: dirD)
            }
            DispatchQueue.global().asyncAfter(deadline: .now() + 0.18) {
                serverD = try? MockConsoleV2Server(socketURL: cfgD.consoleV2SocketURL)
            }
            let clientD = ControlSocketClient(configuration: cfgD)
            _ = try await clientD.connect()
            clientD.disconnect()
        }

        // 6. Wire validation, non-trapping gateway_pid, oversize inbound, EOF FIFO, peer auth failure (P0-4, P1-2, P1-6).
        do {
            for badPID in ["5000000000", "1", "-5", "null", "\"abc\"", "\(Int(getpid()) + 50000)"] {
                let dir = try makePrivateTempDir()
                defer { try? FileManager.default.removeItem(at: dir) }
                let cfg = makeTestConfig(supportDir: dir)
                let server = try MockConsoleV2Server(
                    socketURL: cfg.consoleV2SocketURL,
                    mode: .badGatewayPID(rawJSON: badPID)
                )
                defer { server.stop() }
                let client = ControlSocketClient(configuration: cfg)
                do {
                    _ = try await client.connect()
                    fatalError("expected handshakeFailed for bad gateway_pid \(badPID)")
                } catch ControlSocketError.handshakeFailed {
                    // expected, zero trap!
                }
            }

            // Immediate EOF after attached: .attached MUST precede .disconnected.
            do {
                let dir = try makePrivateTempDir()
                defer { try? FileManager.default.removeItem(at: dir) }
                let cfg = makeTestConfig(supportDir: dir)
                let server = try MockConsoleV2Server(socketURL: cfg.consoleV2SocketURL, mode: .immediateEOF)
                defer { server.stop() }
                var seq: [String] = []
                let client = ControlSocketClient(configuration: cfg) { ev in
                    switch ev {
                    case .attached: seq.append("attached")
                    case .disconnected: seq.append("disconnected")
                    default: break
                    }
                }
                _ = try await client.connect()
                try await wait { seq.count >= 2 }
                precondition(seq == ["attached", "disconnected"], "expected [attached, disconnected], got \(seq)")
            }

            // Oversize inbound frame rejected cleanly.
            do {
                let dir = try makePrivateTempDir()
                defer { try? FileManager.default.removeItem(at: dir) }
                var cfg = makeTestConfig(supportDir: dir)
                cfg.maxInboundLineBytes = 4096
                let server = try MockConsoleV2Server(socketURL: cfg.consoleV2SocketURL, mode: .oversizeInbound(lineLength: 8192))
                defer { server.stop() }
                var disconnectedErr: ControlSocketError?
                let client = ControlSocketClient(configuration: cfg) { ev in
                    if case .disconnected(let err) = ev { disconnectedErr = err }
                }
                _ = try await client.connect()
                try await wait { disconnectedErr != nil }
                if case .frameTooLarge = disconnectedErr {} else {
                    fatalError("expected frameTooLarge disconnect, got \(String(describing: disconnectedErr))")
                }
            }

            // Peer auth fail-closed on path and UID mismatch.
            do {
                let dir = try makePrivateTempDir()
                defer { try? FileManager.default.removeItem(at: dir) }
                let server = try MockConsoleV2Server(socketURL: dir.appendingPathComponent("console-v2.sock"))
                defer { server.stop() }

                var wrongPathCfg = makeTestConfig(supportDir: dir)
                wrongPathCfg.allowedPeerExecutablePaths = ["/usr/bin/true"]
                let c1 = ControlSocketClient(configuration: wrongPathCfg)
                do {
                    _ = try await c1.connect()
                    fatalError("expected peerAuthenticationFailed for wrong executable path")
                } catch ControlSocketError.peerAuthenticationFailed {
                    // expected
                }

                var wrongUIDCfg = makeTestConfig(supportDir: dir)
                wrongUIDCfg.expectedPeerUID = getuid() &+ 1
                let c2 = ControlSocketClient(configuration: wrongUIDCfg)
                do {
                    _ = try await c2.connect()
                    fatalError("expected peerAuthenticationFailed for wrong UID")
                } catch ControlSocketError.peerAuthenticationFailed {
                    // expected
                }
            }
        }

        print("PASS live ControlSocketClient v2, GuardModel RPCs, non-blocking write/disconnect, cancellation, session isolation, guard.lock 0.6.2 & peer auth")
    }

    @MainActor static func verifyProxyStatusSummaryDecoding() throws {
        let externalJSON = #"""
        {
          "mode": "external_tun",
          "mode_experimental": false,
          "builtin_available": true,
          "builtin_configured": false,
          "dns_capture_verified": false,
          "dns_boundary_note": "外部 Clash Verge TUN 接管系统路由（受局域网排除路由、IPv6 与 Verge 规则模式影响）",
          "dns_bootstrap_policy": null,
          "generation": 42,
          "groups_revision": 7,
          "controller_ok": true,
          "upstream_port": 7893,
          "entry_group": "Proxy",
          "active_leaf": "HK-01",
          "active_protocol": "vless",
          "selection_mode": "automatic",
          "backup_summary": "当前节点可用，暂无可确认的备用节点",
          "backup_healthy_count": 0,
          "backup_total_count": 2,
          "leases": {
            "tun_remaining_ms": 12500,
            "vpn_remaining_ms": 44000,
            "proxy_remaining_ms": 8200,
            "audit_remaining_ms": 1900
          },
          "block_reason": null,
          "pending_checks": [],
          "failover": {
            "state": "trusted",
            "group": "AutoFallback",
            "fallback_group": "Proxy",
            "members": ["HK-01", "JP-01"],
            "digest_v2": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "enrolled_digest_v2": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "test_url": "https://cp.cloudflare.com/generate_204",
            "rechecking": false,
            "last_recheck_ts": 1700000000,
            "next_recheck_in_ms": 30000,
            "note": "ok"
          },
          "config": {
            "active_snapshot_id": null,
            "rollback_available": false
          }
        }
        """#
        let external = try JSONDecoder().decode(ProxyStatusSummary.self, from: Data(externalJSON.utf8))
        precondition(external.mode == .externalTun && !external.modeExperimental)
        precondition(external.builtinAvailable && !external.builtinConfigured)
        precondition(external.generation == 42 && external.groupsRevision == 7)
        precondition(external.controllerOK && external.upstreamPort == 7893)
        precondition(external.entryGroup == "Proxy" && external.activeLeaf == "HK-01" && external.activeProtocol == "vless")
        precondition(external.selectionMode == .automatic)
        precondition(external.backupHealthyCount == 0 && external.backupTotalCount == 2)
        precondition(external.backupSummary == ProxyStatusSummary.noConfirmedBackupCopy)
        precondition(external.displayBackupSummary(primaryAvailable: true) == "当前节点可用，暂无可确认的备用节点")
        precondition(external.leases.tunRemainingMs == 12500 && external.leases.vpnRemainingMs == 44000)
        precondition(external.leases.proxyRemainingMs == 8200 && external.leases.auditRemainingMs == 1900)
        precondition(external.failover.state == .trusted && external.failover.members == ["HK-01", "JP-01"])
        precondition(!external.config.rollbackAvailable)

        let builtinJSON = #"""
        {
          "mode": "builtin_app_only",
          "mode_experimental": true,
          "builtin_available": true,
          "builtin_configured": true,
          "dns_capture_verified": false,
          "dns_bootstrap_policy": "explicit_bootstrap_dns",
          "generation": 9,
          "groups_revision": 3,
          "controller_ok": true,
          "upstream_port": 17893,
          "entry_group": "BuiltinProxy",
          "active_leaf": "US-01",
          "active_protocol": "trojan",
          "selection_mode": "manual",
          "backup_summary": "",
          "backup_healthy_count": 1,
          "backup_total_count": 3,
          "leases": {
            "tun_remaining_ms": 0,
            "vpn_remaining_ms": 30000,
            "proxy_remaining_ms": 15000,
            "audit_remaining_ms": 2000
          },
          "block_reason": null,
          "pending_checks": [],
          "failover": {
            "state": "changed_pending_review",
            "group": "BuiltinAuto",
            "members": ["US-01", "SG-01"],
            "digest_v2": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
            "enrolled_digest_v2": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "rechecking": true,
            "next_recheck_in_ms": 10000,
            "note": "pending"
          },
          "config": {
            "active_snapshot_id": "snap-1",
            "active_digest_v2": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
            "active_created_at": 1700000100,
            "active_node_count": 3,
            "active_entry_group": "BuiltinProxy",
            "active_bootstrap_policy": "explicit_bootstrap_dns",
            "rollback_available": true,
            "previous_snapshot_id": "snap-0",
            "previous_digest_v2": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "previous_created_at": 1700000000,
            "previous_node_count": 2,
            "previous_entry_group": "BuiltinProxy",
            "previous_bootstrap_policy": "ip_only_zero_bootstrap_dns"
          }
        }
        """#
        let builtinObj = try JSONSerialization.jsonObject(with: Data(builtinJSON.utf8))
        let store = ProxyStore()
        store.applyStatusEvent([
            "ready": true,
            "manual": false,
            "firewall": true,
            "proxy": builtinObj
        ])
        precondition(store.gatewayConnected && store.gatewayReady && store.firewallActive && !store.manualBlocked)
        precondition(store.status.mode == .builtinAppOnly && store.status.modeExperimental)
        precondition(store.status.upstreamPort == 17893)
        precondition(store.status.dnsBootstrapPolicy == .explicitBootstrapDns)
        precondition(store.status.selectionMode == .manual)
        precondition(store.status.failover.state == .changedPendingReview && store.status.failover.canTrust)
        precondition(store.status.config.rollbackAvailable && store.rollbackInfo.rollbackAvailable)
        precondition(store.status.config.activeSnapshot?.nodeCount == 3)
        precondition(store.status.config.previousSnapshot?.snapshotId == "snap-0")
        precondition(store.primaryNodeAvailable)
        precondition(store.status.displayBackupSummary(primaryAvailable: store.primaryNodeAvailable) == "当前节点可用，另有 1/3 个已确认备用节点")

        let minimal = try JSONDecoder().decode(ProxyStatusSummary.self, from: Data("{}".utf8))
        precondition(minimal.mode == .externalTun && minimal.upstreamPort == 7893)
        precondition(minimal.displayBackupSummary(primaryAvailable: true) == "当前节点可用，暂无可确认的备用节点")
        precondition(minimal.displayBackupSummary(primaryAvailable: false) == "当前节点与备用节点均未确认可用")

        // Verify non-JSON object (NSNull) in status event does not throw NSInvalidArgumentException.
        store.applyStatusEvent(["ready": true, "proxy": NSNull()])
        precondition(store.gatewayConnected)
    }

    @MainActor static func main() async throws {
        NSApplication.shared.setActivationPolicy(.prohibited)
        try verifyProxyStatusSummaryDecoding()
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
        if CommandLine.arguments[1] == "--test-runtime-missing" {
            precondition(Bundle.main.bundleURL.pathExtension == "app")
            precondition(!SetupState.runtimeAvailable())
            fresh.setup.runtime = false
            precondition(fresh.setupItems.pending.map(\.id) == ["runtime"])
            precondition(fresh.setupItems.pending.first?.action == .guide)
            precondition(fresh.setupItems.passed.isEmpty)
            print("PASS native bundle missing core binaries rejected without Python")
            return
        }
        if CommandLine.arguments[1] == "--test-runtime-present" {
            precondition(Bundle.main.bundleURL.pathExtension == "app")
            precondition(Bundle.main.path(forResource: "guard", ofType: "py") == nil)
            precondition(SetupState.runtimeAvailable())
            print("PASS native bundle runtime checks pass with zero Python files")
            return
        }
        if CommandLine.arguments[1] == "--test-full" {
            let file = SetupState.bundledSanta!
            precondition(Bundle.main.path(forResource: "guard", ofType: "py") == nil)
            precondition(fresh.canStartSantaInstall && fresh.santaStatus.contains("无需下载"))
            precondition(SetupState.verifyInstaller(file))
            precondition(!SetupState.verifyInstaller(file.deletingLastPathComponent().appendingPathComponent("other.pkg")))
            print("PASS Full bundle on first launch without proxy or firewall, verified official installer")
            return
        }
        if CommandLine.arguments[1] == "--test-damaged" {
            let file = SetupState.bundledSanta!
            precondition(Bundle.main.path(forResource: "guard", ofType: "py") == nil)
            precondition(!SetupState.verifyInstaller(file))
            fresh.requestSantaInstall()
            try await wait { !fresh.setup.checkingInstaller }
            precondition(fresh.setup.installerNote.contains("未通过验证") && fresh.manual)
            print("PASS modified installer rejected natively and manual block preserved")
            return
        }
        precondition(SetupState.runtimeAvailable())
        precondition(SetupState.bundledSanta == nil && !fresh.canStartSantaInstall)
        precondition(!SetupState.verifyInstaller(URL(fileURLWithPath: "/tmp/santa-2026.11.pkg")))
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
        func rawActions() throws -> [String] {
            try String(contentsOf: log, encoding: .utf8)
                .components(separatedBy: .newlines)
                .filter { !$0.isEmpty }
        }
        func actions() throws -> [String] {
            try rawActions().filter { !["setup", "update-interval", "quit"].contains($0) }
        }
        func setupActionCount() throws -> Int {
            try rawActions().filter { $0 == "setup" }.count
        }

        let model = GuardModel(preferences: prefs)
        model.start()
        try await wait { model.setup.report != nil && model.tun }
        precondition(model.selectedPage == .setup && !model.setup.deferred)
        precondition(model.setupItems.pending.map(\.id) == ["rules"])
        let setupsBeforeBurst = try setupActionCount()
        precondition(setupsBeforeBurst == 1, "expected 1 initial setup action, got \(setupsBeforeBurst)")
        for _ in 1...8 { model.refreshSetup() }
        precondition(model.setup.checking)
        try await wait { !model.setup.checking }
        let setupsAfterBurst = try setupActionCount()
        precondition(
            setupsAfterBurst == setupsBeforeBurst + 1,
            "refreshSetup() burst failed to deduplicate: before=\(setupsBeforeBurst), after=\(setupsAfterBurst)"
        )
        var sent = try actions()
        precondition(sent.isEmpty)
        model.send("santa")
        model.send("santa")
        try await wait { !model.authorizing && !model.setup.authorizationError.isEmpty }
        let setupsBeforeRetry = try setupActionCount()
        model.refreshSetup()
        try await wait { !model.setup.checking }
        let setupsAfterRetry = try setupActionCount()
        precondition(setupsAfterRetry == setupsBeforeRetry + 1)
        sent = try actions()
        precondition(sent == ["santa"] && !model.setupComplete)
        model.send("santa")
        try await wait { model.setupComplete }
        precondition(model.setupItems.pending.isEmpty && model.setup.deferred)
        model.selectBasic(true)
        precondition(!model.setup.basic)
        model.manual = true
        precondition(!model.setupComplete && model.setupItems.pending.map(\.id) == ["manual"])
        let setupsBeforeManualRefresh = try setupActionCount()
        model.refreshSetup()
        try await wait { !model.setup.checking }
        let setupsAfterManualRefresh = try setupActionCount()
        precondition(setupsAfterManualRefresh == setupsBeforeManualRefresh + 1)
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
        precondition(next.setupItems.pending.map(\.id) == ["runtime"])
        precondition(next.setupItems.pending.first?.action == .guide)
        precondition(next.setupItems.passed.isEmpty)
        next.setup.runtime = true
        next.setup.report = SetupReport(proxy: "controller", managed: false, cli: "ok",
                                       santa: "extension", enrolled: false, desktopManaged: true, checks: true)
        precondition(next.setupItems.passed.contains("原生核心"))
        precondition(next.requiresSanta && next.needsSantaSetup)
        precondition(next.setupItems.pending.map(\.id) == ["controller", "extension"])

        let builtinPending = GuardModel(preferences: prefs)
        builtinPending.setup.runtime = true
        builtinPending.setup.report = SetupReport(
            proxy: "controller", managed: true, cli: "ok", santa: "ready",
            enrolled: true, desktopManaged: false, checks: true, builtinConfigured: false
        )
        precondition(builtinPending.setupItems.pending.first?.id == "config")
        precondition(builtinPending.setupItems.pending.first?.action == .openProxy)
        sent = try actions()
        precondition(sent == ["santa", "santa", "authorize"])
        manual.shutdown()

        try await verifyControlSocketAndGuardModelLive()
        print("PASS first launch, cancellation, refresh, enrollment, manual block, relaunch, basic mode, native runtime, Santa tamper, ProxyStatusSummary and live ControlSocket v2")
    }
}
