import Darwin
import Foundation
import Security

// MARK: - Canonical Constants (§10.2 & §10.3)

public enum ControlSocketConstants {
    public static let protocolVersion: Int = 2
    public static let consoleV2SocketName: String = "console-v2.sock"
    public static let consoleV1SocketName: String = "console-v1.sock"
    public static let guardLockName: String = "guard.lock"
    public static let siblingGatewayBinaryName: String = "cfc-gateway"
    public static let defaultCapabilities: [String] = ["proxy-v1", "traffic-v1"]

    /// Maximum NDJSON line size (excluding trailing `\n`) for normal console requests (8 KiB).
    public static let maxNormalRequestLineBytes: Int = 8 * 1024

    /// Maximum NDJSON line size (excluding trailing `\n`) allowed ONLY for `proxy.import_preview` (768 KiB).
    public static let maxImportPreviewRequestLineBytes: Int = 768 * 1024

    /// Maximum NDJSON line size (excluding trailing `\n`) accepted from `cfc-gateway` (256 KiB).
    public static let maxInboundLineBytes: Int = 256 * 1024

    /// Maximum retry window when spawning sibling `cfc-gateway --service` (10s).
    public static let defaultConnectTimeout: TimeInterval = 10.0

    /// Maximum time to wait for the `hello` -> `attached` handshake response (5s).
    public static let defaultHandshakeTimeout: TimeInterval = 5.0

    /// Default per-request RPC timeout (10s).
    public static let defaultRequestTimeout: TimeInterval = 10.0

    /// Polling interval while waiting for `cfc-gateway` to bind `console-v2.sock`.
    public static let defaultRetryInterval: TimeInterval = 0.05

    /// Protected app group offset (`60000 + uid`), forbidden on `console-v2.sock`.
    public static let protectedGIDOffset: UInt32 = 60_000

    /// Canonical private support directory (`~/Library/Application Support/ClashForClaude`).
    public static var defaultSupportDirectory: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/ClashForClaude", isDirectory: true)
    }
}

// MARK: - Value Types, Errors & Events

/// Kernel-verified identity of the connected `console-v2.sock` peer.
public struct ControlSocketPeerIdentity: Equatable, Sendable {
    public let uid: uid_t
    public let gid: gid_t
    public let pid: pid_t
    public let pidVersion: Int32
    public let executablePath: String

    public init(uid: uid_t, gid: gid_t, pid: pid_t, pidVersion: Int32, executablePath: String) {
        self.uid = uid
        self.gid = gid
        self.pid = pid
        self.pidVersion = pidVersion
        self.executablePath = executablePath
    }
}

/// Handshake metadata returned by `cfc-gateway` in the `attached` event.
public struct ControlSocketAttachedInfo: Equatable, Sendable {
    public let protocolVersion: Int
    public let sessionID: String
    public let gatewayVersion: String
    public let gatewayPID: pid_t
    public let experimentalBuiltinAllowed: Bool
    public let dnsCaptureVerified: Bool
    public let peer: ControlSocketPeerIdentity

    public init(
        protocolVersion: Int,
        sessionID: String,
        gatewayVersion: String,
        gatewayPID: pid_t,
        experimentalBuiltinAllowed: Bool,
        dnsCaptureVerified: Bool,
        peer: ControlSocketPeerIdentity
    ) {
        self.protocolVersion = protocolVersion
        self.sessionID = sessionID
        self.gatewayVersion = gatewayVersion
        self.gatewayPID = gatewayPID
        self.experimentalBuiltinAllowed = experimentalBuiltinAllowed
        self.dnsCaptureVerified = dnsCaptureVerified
        self.peer = peer
    }
}

/// Diagnostic details when an existing 0.6.2 gateway holds `guard.lock` + `console-v1.sock`.
public struct ControlSocketLegacyGatewayInfo: Equatable, Sendable {
    public let lockPath: String
    public let legacySocketPath: String

    public init(lockPath: String, legacySocketPath: String) {
        self.lockPath = lockPath
        self.legacySocketPath = legacySocketPath
    }
}

/// All 16 canonical `console-v2.sock` RPC error codes (§10.3) plus forward-compatible `.unknown`.
public enum ControlSocketRPCErrorCode: Equatable, Hashable, Sendable, CustomStringConvertible {
    case unauthorized
    case frameTooLarge
    case unknownAction
    case staleGeneration
    case digestMismatch
    case previewExpired
    case subscriptionUnsupportedIn07
    case unsupportedProtocol
    case dnsBootstrapRequired
    case groupUnshared
    case invalidNode
    case rateLimited
    case noBuiltinConfig
    case binaryUntrusted
    case noRollbackSnapshot
    case helperRejected
    case unknown(String)

    public init(wireValue: String) {
        switch wireValue {
        case "E_UNAUTHORIZED": self = .unauthorized
        case "E_FRAME_TOO_LARGE": self = .frameTooLarge
        case "E_UNKNOWN_ACTION": self = .unknownAction
        case "E_STALE_GENERATION": self = .staleGeneration
        case "E_DIGEST_MISMATCH": self = .digestMismatch
        case "E_PREVIEW_EXPIRED": self = .previewExpired
        case "E_SUBSCRIPTION_UNSUPPORTED_IN_0_7": self = .subscriptionUnsupportedIn07
        case "E_UNSUPPORTED_PROTOCOL": self = .unsupportedProtocol
        case "E_DNS_BOOTSTRAP_REQUIRED": self = .dnsBootstrapRequired
        case "E_GROUP_UNSHARED": self = .groupUnshared
        case "E_INVALID_NODE": self = .invalidNode
        case "E_RATE_LIMITED": self = .rateLimited
        case "E_NO_BUILTIN_CONFIG": self = .noBuiltinConfig
        case "E_BINARY_UNTRUSTED": self = .binaryUntrusted
        case "E_NO_ROLLBACK_SNAPSHOT": self = .noRollbackSnapshot
        case "E_HELPER_REJECTED": self = .helperRejected
        default: self = .unknown(wireValue)
        }
    }

    public var wireValue: String {
        switch self {
        case .unauthorized: return "E_UNAUTHORIZED"
        case .frameTooLarge: return "E_FRAME_TOO_LARGE"
        case .unknownAction: return "E_UNKNOWN_ACTION"
        case .staleGeneration: return "E_STALE_GENERATION"
        case .digestMismatch: return "E_DIGEST_MISMATCH"
        case .previewExpired: return "E_PREVIEW_EXPIRED"
        case .subscriptionUnsupportedIn07: return "E_SUBSCRIPTION_UNSUPPORTED_IN_0_7"
        case .unsupportedProtocol: return "E_UNSUPPORTED_PROTOCOL"
        case .dnsBootstrapRequired: return "E_DNS_BOOTSTRAP_REQUIRED"
        case .groupUnshared: return "E_GROUP_UNSHARED"
        case .invalidNode: return "E_INVALID_NODE"
        case .rateLimited: return "E_RATE_LIMITED"
        case .noBuiltinConfig: return "E_NO_BUILTIN_CONFIG"
        case .binaryUntrusted: return "E_BINARY_UNTRUSTED"
        case .noRollbackSnapshot: return "E_NO_ROLLBACK_SNAPSHOT"
        case .helperRejected: return "E_HELPER_REJECTED"
        case .unknown(let raw): return raw
        }
    }

    public var description: String { wireValue }
}

/// Structured RPC error returned in a `reply` (`ok: false`) frame.
public struct ControlSocketRPCError: Error, LocalizedError, Equatable, Sendable {
    public let id: UInt64?
    public let action: String?
    public let code: ControlSocketRPCErrorCode
    public let message: String
    public let retryAfterMs: UInt64?

    public init(
        id: UInt64?,
        action: String?,
        code: ControlSocketRPCErrorCode,
        message: String,
        retryAfterMs: UInt64? = nil
    ) {
        self.id = id
        self.action = action
        self.code = code
        self.message = message
        self.retryAfterMs = retryAfterMs
    }

    public var errorDescription: String? {
        if message.isEmpty {
            return code.wireValue
        }
        return "\(code.wireValue): \(message)"
    }
}

/// Transport, lock, peer-auth, framing, and lifecycle errors for `ControlSocketClient`.
public enum ControlSocketError: Error, LocalizedError, Equatable, Sendable {
    case legacyGatewayDetected(ControlSocketLegacyGatewayInfo)
    case insecureSupportDirectory(String)
    case invalidLockFile(String)
    case invalidSocketPath(String)
    case gatewayBinaryUnavailable(String)
    case gatewaySpawnFailed(errno: Int32, detail: String)
    case gatewaySpawnExitedEarly(status: Int32)
    case connectTimedOut(TimeInterval)
    case connectionFailed(errno: Int32, detail: String)
    case peerAuthenticationFailed(String)
    case handshakeFailed(String)
    case notConnected
    case frameTooLarge(byteCount: Int, limit: Int)
    case invalidPayload(String)
    case writeFailed(errno: Int32, detail: String)
    case requestTimedOut(id: UInt64, action: String, timeout: TimeInterval)
    case rpcError(ControlSocketRPCError)
    case disconnected(String)

    public var errorDescription: String? {
        switch self {
        case .legacyGatewayDetected:
            return "检测到旧版网关（0.6.2）正在运行并保护现有连接，未自动停止。请在方便中断连接时手动停止旧网关后再切换。"
        case .insecureSupportDirectory(let detail):
            return "网关私有目录安全校验失败：\(detail)"
        case .invalidLockFile(let detail):
            return "网关互斥锁文件异常：\(detail)"
        case .invalidSocketPath(let detail):
            return "控制套接字路径校验失败：\(detail)"
        case .gatewayBinaryUnavailable(let detail):
            return "安装不完整：缺少同包网关程序（\(detail)）"
        case .gatewaySpawnFailed(let code, let detail):
            return "无法启动本地网关（errno=\(code)）：\(detail)"
        case .gatewaySpawnExitedEarly(let status):
            return "本地网关在启动阶段提前退出（status=\(status)）"
        case .connectTimedOut(let seconds):
            return "等待本地网关就绪超时（\(Int(seconds.rounded())) 秒）"
        case .connectionFailed(let code, let detail):
            return "连接控制套接字失败（errno=\(code)）：\(detail)"
        case .peerAuthenticationFailed(let detail):
            return "控制通道对端身份鉴权失败：\(detail)"
        case .handshakeFailed(let detail):
            return "控制通道 v2 握手失败：\(detail)"
        case .notConnected:
            return "控制通道尚未连接"
        case .frameTooLarge(let byteCount, let limit):
            return "消息长度超限（\(byteCount) 字节 > 上限 \(limit) 字节）"
        case .invalidPayload(let detail):
            return "无效的请求载荷：\(detail)"
        case .writeFailed(let code, let detail):
            return "写入控制通道失败（errno=\(code)）：\(detail)"
        case .requestTimedOut(let id, let action, let timeout):
            return "请求超时（id=\(id), action=\(action), timeout=\(String(format: "%.1fs", timeout))）"
        case .rpcError(let rpc):
            return rpc.errorDescription
        case .disconnected(let detail):
            return detail.isEmpty ? "控制通道已断开" : "控制通道已断开：\(detail)"
        }
    }
}

/// Successful `reply` (`ok: true`) returned by `ControlSocketClient.request(...)`.
public struct ControlSocketReply: Sendable {
    public let id: UInt64
    public let action: String?
    public let ok: Bool
    public let rawLineData: Data
    public let rawData: Data?

    public init(id: UInt64, action: String?, ok: Bool, rawLineData: Data, rawData: Data?) {
        self.id = id
        self.action = action
        self.ok = ok
        self.rawLineData = rawLineData
        self.rawData = rawData
    }

    public func dataObject() -> Any? {
        guard let rawData else { return nil }
        return try? JSONSerialization.jsonObject(with: rawData, options: [.fragmentsAllowed])
    }

    public func dataDictionary() -> [String: Any]? {
        dataObject() as? [String: Any]
    }

    public func decodeData<T: Decodable>(
        _ type: T.Type,
        decoder: JSONDecoder = JSONDecoder()
    ) throws -> T {
        guard let rawData else {
            throw ControlSocketError.invalidPayload("reply id=\(id) contains no data payload")
        }
        return try decoder.decode(type, from: rawData)
    }
}

/// Events dispatched in strict FIFO order on `@MainActor`.
public enum ControlSocketEvent: Sendable {
    case attached(ControlSocketAttachedInfo)
    case legacyGatewayDetected(ControlSocketLegacyGatewayInfo)
    case status(Data)
    case setup(Data)
    case info(message: String, authorized: Bool?)
    case error(code: ControlSocketRPCErrorCode?, message: String)
    case replace(version: String)
    case fatal(message: String)
    case unmatchedReply(ControlSocketReply)
    case unmatchedRPCError(ControlSocketRPCError)
    case disconnected(ControlSocketError?)

    /// Parse the JSON object dictionary for `.status` or `.setup` frames on the consumer actor.
    public func jsonObject() -> [String: Any]? {
        switch self {
        case .status(let data), .setup(let data):
            return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        default:
            return nil
        }
    }

    /// Extract the nested `report` dictionary from a `.setup` frame.
    public func setupReportDictionary() -> [String: Any]? {
        guard case .setup = self else { return nil }
        return jsonObject()?["report"] as? [String: Any]
    }
}

// MARK: - Configuration

public struct ControlSocketConfiguration: Sendable {
    public var supportDirectory: URL
    public var consoleVersion: String
    public var capabilities: [String]
    public var verifyIsolation: Bool
    public var spawnIfUnavailable: Bool
    public var gatewayExecutableURL: URL?
    public var gatewayArguments: [String]?
    public var gatewayEnvironmentOverrides: [String: String]
    public var expectedPeerUID: uid_t
    public var expectedPeerGID: gid_t
    public var allowedPeerExecutablePaths: [String]?
    public var verifyPeerCodeSignature: Bool
    public var connectTimeout: TimeInterval
    public var handshakeTimeout: TimeInterval
    public var retryInterval: TimeInterval
    public var defaultRequestTimeout: TimeInterval
    public var maxNormalRequestLineBytes: Int
    public var maxImportPreviewRequestLineBytes: Int
    public var maxInboundLineBytes: Int

    public init(
        supportDirectory: URL = ControlSocketConstants.defaultSupportDirectory,
        consoleVersion: String = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.7.0",
        capabilities: [String] = ControlSocketConstants.defaultCapabilities,
        verifyIsolation: Bool = CommandLine.arguments.contains("--verify-isolation"),
        spawnIfUnavailable: Bool = true,
        gatewayExecutableURL: URL? = nil,
        gatewayArguments: [String]? = nil,
        gatewayEnvironmentOverrides: [String: String] = [:],
        expectedPeerUID: uid_t = getuid(),
        expectedPeerGID: gid_t = getgid(),
        allowedPeerExecutablePaths: [String]? = nil,
        verifyPeerCodeSignature: Bool = true,
        connectTimeout: TimeInterval = ControlSocketConstants.defaultConnectTimeout,
        handshakeTimeout: TimeInterval = ControlSocketConstants.defaultHandshakeTimeout,
        retryInterval: TimeInterval = ControlSocketConstants.defaultRetryInterval,
        defaultRequestTimeout: TimeInterval = ControlSocketConstants.defaultRequestTimeout,
        maxNormalRequestLineBytes: Int = ControlSocketConstants.maxNormalRequestLineBytes,
        maxImportPreviewRequestLineBytes: Int = ControlSocketConstants.maxImportPreviewRequestLineBytes,
        maxInboundLineBytes: Int = ControlSocketConstants.maxInboundLineBytes
    ) {
        self.supportDirectory = supportDirectory
        self.consoleVersion = consoleVersion
        self.capabilities = capabilities
        self.verifyIsolation = verifyIsolation
        self.spawnIfUnavailable = spawnIfUnavailable
        self.gatewayExecutableURL = gatewayExecutableURL
        self.gatewayArguments = gatewayArguments
        self.gatewayEnvironmentOverrides = gatewayEnvironmentOverrides
        self.expectedPeerUID = expectedPeerUID
        self.expectedPeerGID = expectedPeerGID
        self.allowedPeerExecutablePaths = allowedPeerExecutablePaths
        self.verifyPeerCodeSignature = verifyPeerCodeSignature
        self.connectTimeout = connectTimeout
        self.handshakeTimeout = handshakeTimeout
        self.retryInterval = retryInterval
        self.defaultRequestTimeout = defaultRequestTimeout
        self.maxNormalRequestLineBytes = maxNormalRequestLineBytes
        self.maxImportPreviewRequestLineBytes = maxImportPreviewRequestLineBytes
        self.maxInboundLineBytes = maxInboundLineBytes
    }

    public static func production(
        consoleVersion: String? = nil,
        verifyIsolation: Bool = CommandLine.arguments.contains("--verify-isolation")
    ) -> ControlSocketConfiguration {
        ControlSocketConfiguration(
            consoleVersion: consoleVersion
                ?? (Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.7.0"),
            verifyIsolation: verifyIsolation
        )
    }

    public var consoleV2SocketURL: URL {
        supportDirectory.appendingPathComponent(ControlSocketConstants.consoleV2SocketName, isDirectory: false)
    }

    public var consoleV1SocketURL: URL {
        supportDirectory.appendingPathComponent(ControlSocketConstants.consoleV1SocketName, isDirectory: false)
    }

    public var guardLockURL: URL {
        supportDirectory.appendingPathComponent(ControlSocketConstants.guardLockName, isDirectory: false)
    }
}

// MARK: - Internal POSIX & Security Helpers

/// Direct binding to libc `flock(2)` because Darwin's `struct flock` shadows the function name in Swift.
@_silgen_name("flock")
private func posixFlock(_ fd: Int32, _ operation: Int32) -> Int32

private enum ControlSocketPOSIX {
    /// Darwin `RTLD_DEFAULT` (`(void *)-2`), unavailable as a Swift Clang macro.
    private static var rtldDefault: UnsafeMutableRawPointer? { UnsafeMutableRawPointer(bitPattern: -2) }
    /// Darwin `PROC_PIDPATHINFO_MAXSIZE` (`4 * MAXPATHLEN` = 4096).
    private static let procPidPathMaxSize = 4 * Int(MAXPATHLEN)

    private typealias AuditTokenToUIDFn = @convention(c) (audit_token_t) -> uid_t
    private typealias AuditTokenToGIDFn = @convention(c) (audit_token_t) -> gid_t
    private typealias AuditTokenToPIDFn = @convention(c) (audit_token_t) -> pid_t
    private typealias AuditTokenToPIDVersionFn = @convention(c) (audit_token_t) -> Int32
    private typealias ProcPidPathAuditTokenFn = @convention(c) (
        UnsafeMutablePointer<audit_token_t>,
        UnsafeMutableRawPointer,
        UInt32
    ) -> Int32

    static func monotonicNowNs() -> UInt64 {
        clock_gettime_nsec_np(CLOCK_MONOTONIC)
    }

    static func errnoDescription(_ code: Int32) -> String {
        guard let cstr = strerror(code) else { return "errno \(code)" }
        return String(cString: cstr)
    }

    static func sanitizedDuration(_ value: TimeInterval, minimum: TimeInterval, fallback: TimeInterval) -> TimeInterval {
        guard value.isFinite, value > 0 else { return max(minimum, fallback) }
        return max(minimum, value)
    }

    static func durationToNs(_ value: TimeInterval, minimum: TimeInterval, fallback: TimeInterval) -> UInt64 {
        let clamped = min(sanitizedDuration(value, minimum: minimum, fallback: fallback), 86_400.0)
        return UInt64(clamped * 1_000_000_000.0)
    }

    static func procPidPath(pid: pid_t) -> String? {
        guard pid > 0 else { return nil }
        var buf = [UInt8](repeating: 0, count: procPidPathMaxSize)
        let rc = buf.withUnsafeMutableBytes { raw -> Int32 in
            guard let base = raw.baseAddress else { return -1 }
            return proc_pidpath(pid, base, UInt32(raw.count))
        }
        guard rc > 0, Int(rc) < buf.count else { return nil }
        let slice = buf.prefix(Int(rc))
        if slice.contains(0) { return nil }
        return String(bytes: slice, encoding: .utf8)
    }

    /// Resolve peer executable path strictly via `proc_pidpath_audittoken` (macOS 11.0+).
    /// Never falls back to PID-only `proc_pidpath(pid:)` so recycled PIDs with mismatched
    /// `pidversion` fail closed.
    static func procPidPathStrict(auditToken: inout audit_token_t) throws -> String {
        guard let sym = dlsym(rtldDefault, "proc_pidpath_audittoken") else {
            throw ControlSocketError.peerAuthenticationFailed(
                "proc_pidpath_audittoken symbol unavailable"
            )
        }
        let fn = unsafeBitCast(sym, to: ProcPidPathAuditTokenFn.self)
        var buf = [UInt8](repeating: 0, count: procPidPathMaxSize)
        errno = 0
        let rc = buf.withUnsafeMutableBytes { raw -> Int32 in
            guard let base = raw.baseAddress else { return -1 }
            return fn(&auditToken, base, UInt32(raw.count))
        }
        guard rc > 0 else {
            let err = errno
            let detail = err != 0 ? errnoDescription(err) : "rc=\(rc)"
            throw ControlSocketError.peerAuthenticationFailed(
                "proc_pidpath_audittoken failed: \(detail)"
            )
        }
        guard Int(rc) < buf.count else {
            throw ControlSocketError.peerAuthenticationFailed(
                "proc_pidpath_audittoken returned truncated or oversized path"
            )
        }
        let slice = buf.prefix(Int(rc))
        if slice.contains(0) {
            throw ControlSocketError.peerAuthenticationFailed(
                "proc_pidpath_audittoken returned path containing embedded NUL"
            )
        }
        guard let path = String(bytes: slice, encoding: .utf8), !path.isEmpty else {
            throw ControlSocketError.peerAuthenticationFailed(
                "proc_pidpath_audittoken returned invalid UTF-8 path"
            )
        }
        return path
    }

    static func decodeAuditToken(_ token: audit_token_t) -> (euid: uid_t, egid: gid_t, pid: pid_t, pidVersion: Int32) {
        if let euidSym = dlsym(rtldDefault, "audit_token_to_euid"),
           let egidSym = dlsym(rtldDefault, "audit_token_to_egid"),
           let pidSym = dlsym(rtldDefault, "audit_token_to_pid"),
           let verSym = dlsym(rtldDefault, "audit_token_to_pidversion")
        {
            let toEUID = unsafeBitCast(euidSym, to: AuditTokenToUIDFn.self)
            let toEGID = unsafeBitCast(egidSym, to: AuditTokenToGIDFn.self)
            let toPID = unsafeBitCast(pidSym, to: AuditTokenToPIDFn.self)
            let toVer = unsafeBitCast(verSym, to: AuditTokenToPIDVersionFn.self)
            return (toEUID(token), toEGID(token), toPID(token), toVer(token))
        }
        // Canonical XNU `audit_token_t.val` layout:
        // [0]=auid, [1]=euid, [2]=egid, [3]=ruid, [4]=rgid, [5]=pid, [6]=asid, [7]=pidversion.
        return (
            euid: uid_t(token.val.1),
            egid: gid_t(token.val.2),
            pid: pid_t(bitPattern: token.val.5),
            pidVersion: Int32(bitPattern: token.val.7)
        )
    }

    static func currentExecutablePath() -> String? {
        if let path = procPidPath(pid: getpid()) {
            return path
        }
        return Bundle.main.executableURL?.path
    }

    static func siblingGatewayURL() -> URL? {
        guard let selfPath = currentExecutablePath() else { return nil }
        return URL(fileURLWithPath: selfPath)
            .deletingLastPathComponent()
            .appendingPathComponent(ControlSocketConstants.siblingGatewayBinaryName, isDirectory: false)
    }

    static func canonicalizedPath(_ path: String) -> String {
        URL(fileURLWithPath: path).resolvingSymlinksInPath().standardizedFileURL.path
    }

    /// Validate (or safely create with `0o700`) the private gateway support directory.
    /// Rejects symlinks (`O_NOFOLLOW`), foreign ownership, and any group/other mode bits (`mode & 0o077 != 0`).
    static func ensurePrivateSupportDirectory(_ url: URL) throws {
        let path = url.path
        guard !path.isEmpty, !path.utf8.contains(0) else {
            throw ControlSocketError.insecureSupportDirectory("empty or invalid support directory path")
        }

        let openFlags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
        var dirFD = Darwin.open(path, openFlags)
        if dirFD < 0 {
            let openErrno = errno
            if openErrno == ENOENT {
                let parent = url.deletingLastPathComponent()
                do {
                    try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
                } catch {
                    throw ControlSocketError.insecureSupportDirectory(
                        "failed to ensure parent directory: \(error.localizedDescription)"
                    )
                }
                var createdDir = false
                if Darwin.mkdir(path, mode_t(0o700)) == 0 {
                    createdDir = true
                } else if errno != EEXIST {
                    let mkErrno = errno
                    throw ControlSocketError.insecureSupportDirectory(
                        "mkdir(0700) failed: \(errnoDescription(mkErrno))"
                    )
                }
                dirFD = Darwin.open(path, openFlags)
                if dirFD < 0 {
                    let reopenErrno = errno
                    if reopenErrno == ELOOP {
                        throw ControlSocketError.insecureSupportDirectory("support directory must not be a symlink")
                    }
                    throw ControlSocketError.insecureSupportDirectory(
                        "failed to reopen support directory: \(errnoDescription(reopenErrno))"
                    )
                }
                // Tighten mode only when we created the directory (in case umask modified bits).
                if createdDir && Darwin.fchmod(dirFD, mode_t(0o700)) != 0 {
                    let chErrno = errno
                    Darwin.close(dirFD)
                    throw ControlSocketError.insecureSupportDirectory(
                        "fchmod(0700) failed: \(errnoDescription(chErrno))"
                    )
                }
            } else if openErrno == ELOOP {
                throw ControlSocketError.insecureSupportDirectory("support directory must not be a symlink")
            } else if openErrno == ENOTDIR {
                throw ControlSocketError.insecureSupportDirectory("support path is not a directory")
            } else {
                throw ControlSocketError.insecureSupportDirectory(
                    "cannot open support directory safely: \(errnoDescription(openErrno))"
                )
            }
        }
        defer { Darwin.close(dirFD) }

        var st = stat()
        guard Darwin.fstat(dirFD, &st) == 0 else {
            throw ControlSocketError.insecureSupportDirectory(
                "fstat failed on support directory: \(errnoDescription(errno))"
            )
        }
        guard (st.st_mode & S_IFMT) == S_IFDIR else {
            throw ControlSocketError.insecureSupportDirectory("support path is not a directory")
        }
        let myUID = getuid()
        guard st.st_uid == myUID else {
            throw ControlSocketError.insecureSupportDirectory(
                "support directory uid \(st.st_uid) does not match current uid \(myUID)"
            )
        }
        guard (st.st_mode & 0o077) == 0 else {
            let oct = String(st.st_mode & 0o777, radix: 8)
            throw ControlSocketError.insecureSupportDirectory(
                "support directory mode 0o\(oct) must be 0o700 (group/other bits must be zero)"
            )
        }
    }

    enum GuardLockProbeResult {
        case free
        case heldByLegacyGateway(ControlSocketLegacyGatewayInfo)
        case heldByAnotherGateway
    }

    /// Non-destructively inspect `<supportDir>/guard.lock` using `O_CREAT | O_NOFOLLOW | O_RDWR | O_CLOEXEC`
    /// and `flock(LOCK_EX | LOCK_NB)`. Never signals or modifies any running gateway.
    static func probeGuardLock(in configuration: ControlSocketConfiguration) throws -> GuardLockProbeResult {
        let lockPath = configuration.guardLockURL.path
        guard !lockPath.isEmpty, !lockPath.utf8.contains(0) else {
            throw ControlSocketError.invalidLockFile("invalid guard.lock path")
        }

        let fd = Darwin.open(lockPath, O_CREAT | O_NOFOLLOW | O_RDWR | O_CLOEXEC, mode_t(0o600))
        if fd < 0 {
            let err = errno
            if err == ELOOP {
                throw ControlSocketError.invalidLockFile("guard.lock symlink rejected by O_NOFOLLOW")
            }
            throw ControlSocketError.invalidLockFile("failed to open guard.lock: \(errnoDescription(err))")
        }
        defer { Darwin.close(fd) }

        var st = stat()
        guard Darwin.fstat(fd, &st) == 0 else {
            throw ControlSocketError.invalidLockFile("fstat failed on guard.lock: \(errnoDescription(errno))")
        }
        guard (st.st_mode & S_IFMT) == S_IFREG else {
            throw ControlSocketError.invalidLockFile("guard.lock is not a regular file")
        }
        let myUID = getuid()
        guard st.st_uid == myUID else {
            throw ControlSocketError.invalidLockFile(
                "guard.lock uid \(st.st_uid) does not match current uid \(myUID)"
            )
        }

        var flockRC: Int32 = -1
        var flockErrno: Int32 = 0
        while true {
            flockRC = posixFlock(fd, LOCK_EX | LOCK_NB)
            if flockRC == 0 {
                // Lock is free; `defer { close(fd) }` immediately releases the flock before spawning.
                return .free
            }
            flockErrno = errno
            if flockErrno == EINTR {
                continue
            }
            break
        }

        guard flockErrno == EWOULDBLOCK || flockErrno == EAGAIN else {
            throw ControlSocketError.invalidLockFile(
                "flock(LOCK_EX|LOCK_NB) failed on guard.lock: \(errnoDescription(flockErrno))"
            )
        }

        // Lock is held by an active gateway. Confirm that 0.6.2 `console-v1.sock` is an actively
        // listening user-owned Unix domain socket (rejecting stray regular files and stale sockets
        // left behind by a previously crashed 0.6.2 gateway).
        if isLegacyV1SocketActivelyListening(at: configuration.consoleV1SocketURL, expectedUID: myUID) {
            return .heldByLegacyGateway(
                ControlSocketLegacyGatewayInfo(
                    lockPath: lockPath,
                    legacySocketPath: configuration.consoleV1SocketURL.path
                )
            )
        }
        return .heldByAnotherGateway
    }

    /// Non-destructively test whether `console-v1.sock` is a user-owned `S_IFSOCK` with an active
    /// listener (`0` / `EINPROGRESS` / `EAGAIN` on non-blocking `connect`), closing immediately
    /// without transmitting any bytes. Returns `false` for missing, non-socket (`S_IFREG`), or
    /// stale (`ECONNREFUSED`) entries.
    static func isLegacyV1SocketActivelyListening(at socketURL: URL, expectedUID: uid_t) -> Bool {
        let path = socketURL.path
        let pathBytes = Array(path.utf8)
        guard !pathBytes.isEmpty, !pathBytes.contains(0) else { return false }

        var st = stat()
        guard Darwin.lstat(path, &st) == 0 else { return false }
        guard (st.st_mode & S_IFMT) == S_IFSOCK, st.st_uid == expectedUID else { return false }

        var addr = sockaddr_un()
        let sunPathCapacity = MemoryLayout.size(ofValue: addr.sun_path)
        guard pathBytes.count < sunPathCapacity,
              let sunPathOffset = MemoryLayout<sockaddr_un>.offset(of: \.sun_path)
        else { return false }

        let probeFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard probeFD >= 0 else { return false }
        defer { Darwin.close(probeFD) }

        guard Darwin.fcntl(probeFD, F_SETFD, FD_CLOEXEC) == 0 else { return false }
        let flags = Darwin.fcntl(probeFD, F_GETFL, 0)
        guard flags >= 0, Darwin.fcntl(probeFD, F_SETFL, flags | O_NONBLOCK) == 0 else { return false }

        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            for (index, byte) in pathBytes.enumerated() {
                raw[index] = byte
            }
            raw[pathBytes.count] = 0
        }
        let addrLen = sunPathOffset + pathBytes.count + 1
        addr.sun_len = UInt8(addrLen)

        while true {
            let rc = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.connect(probeFD, sockPtr, socklen_t(addrLen))
                }
            }
            if rc == 0 {
                return true
            }
            let err = errno
            if err == EINTR {
                continue
            }
            if err == EINPROGRESS || err == EAGAIN || err == EWOULDBLOCK {
                return true
            }
            return false
        }
    }

    enum ConnectAttempt {
        case connected(Int32)
        case unavailable
    }

    /// Attempt a single non-retried `AF_UNIX` `SOCK_STREAM` connection to `socketURL`.
    static func tryConnectUnixSocket(at socketURL: URL) throws -> ConnectAttempt {
        let path = socketURL.path
        let pathBytes = Array(path.utf8)
        guard !pathBytes.isEmpty, !pathBytes.contains(0) else {
            throw ControlSocketError.invalidSocketPath("empty or NUL-containing socket path")
        }

        var addr = sockaddr_un()
        let sunPathCapacity = MemoryLayout.size(ofValue: addr.sun_path)
        guard pathBytes.count < sunPathCapacity else {
            throw ControlSocketError.invalidSocketPath(
                "Unix socket path length \(pathBytes.count) exceeds sun_path limit \(sunPathCapacity - 1)"
            )
        }

        var st = stat()
        if Darwin.lstat(path, &st) == 0 {
            let fileType = st.st_mode & S_IFMT
            if fileType != S_IFSOCK || st.st_uid != getuid() {
                throw ControlSocketError.invalidSocketPath(
                    "existing entry at \(socketURL.lastPathComponent) is not a user-owned Unix socket"
                )
            }
        } else if errno == ENOENT {
            return .unavailable
        } else {
            throw ControlSocketError.invalidSocketPath(
                "lstat failed on \(socketURL.lastPathComponent): \(errnoDescription(errno))"
            )
        }

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            let err = errno
            throw ControlSocketError.connectionFailed(errno: err, detail: errnoDescription(err))
        }

        if Darwin.fcntl(fd, F_SETFD, FD_CLOEXEC) != 0 {
            let err = errno
            Darwin.close(fd)
            throw ControlSocketError.connectionFailed(
                errno: err,
                detail: "fcntl(FD_CLOEXEC) failed: \(errnoDescription(err))"
            )
        }
        var noSigPipe: Int32 = 1
        if Darwin.setsockopt(
            fd,
            SOL_SOCKET,
            SO_NOSIGPIPE,
            &noSigPipe,
            socklen_t(MemoryLayout<Int32>.size)
        ) != 0 {
            let err = errno
            Darwin.close(fd)
            throw ControlSocketError.connectionFailed(
                errno: err,
                detail: "setsockopt(SO_NOSIGPIPE) failed: \(errnoDescription(err))"
            )
        }

        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            for (index, byte) in pathBytes.enumerated() {
                raw[index] = byte
            }
            raw[pathBytes.count] = 0
        }
        guard let sunPathOffset = MemoryLayout<sockaddr_un>.offset(of: \.sun_path) else {
            Darwin.close(fd)
            throw ControlSocketError.invalidSocketPath("unable to compute sockaddr_un layout")
        }
        let addrLen = sunPathOffset + pathBytes.count + 1
        addr.sun_len = UInt8(addrLen)

        while true {
            let rc = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.connect(fd, sockPtr, socklen_t(addrLen))
                }
            }
            if rc == 0 {
                let fl = Darwin.fcntl(fd, F_GETFL, 0)
                if fl < 0 || Darwin.fcntl(fd, F_SETFL, fl | O_NONBLOCK) != 0 {
                    let err = errno
                    Darwin.close(fd)
                    throw ControlSocketError.connectionFailed(
                        errno: err,
                        detail: "fcntl(O_NONBLOCK) failed: \(errnoDescription(err))"
                    )
                }
                return .connected(fd)
            }
            let err = errno
            if err == EINTR {
                continue
            }
            Darwin.close(fd)
            if err == ENOENT || err == ECONNREFUSED {
                return .unavailable
            }
            throw ControlSocketError.connectionFailed(errno: err, detail: errnoDescription(err))
        }
    }

    /// Inspect Darwin kernel peer credentials on a connected Unix socket FD using
    /// `getpeereid` + `LOCAL_PEERPID` + `LOCAL_PEERTOKEN` + strict `proc_pidpath_audittoken`.
    static func inspectPeer(fd: Int32) throws -> (identity: ControlSocketPeerIdentity, auditToken: audit_token_t) {
        guard fd >= 0 else {
            throw ControlSocketError.peerAuthenticationFailed("invalid socket descriptor")
        }

        var peerUID: uid_t = 0
        var peerGID: gid_t = 0
        guard Darwin.getpeereid(fd, &peerUID, &peerGID) == 0 else {
            throw ControlSocketError.peerAuthenticationFailed(
                "getpeereid failed: \(errnoDescription(errno))"
            )
        }

        var peerPID: pid_t = 0
        var pidLen = socklen_t(MemoryLayout<pid_t>.size)
        let pidRC = Darwin.getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &peerPID, &pidLen)
        guard pidRC == 0 else {
            throw ControlSocketError.peerAuthenticationFailed(
                "LOCAL_PEERPID failed: \(errnoDescription(errno))"
            )
        }
        guard Int(pidLen) == MemoryLayout<pid_t>.size, peerPID > 1 else {
            throw ControlSocketError.peerAuthenticationFailed(
                "LOCAL_PEERPID returned invalid size (\(pidLen)) or PID (\(peerPID))"
            )
        }

        var token = audit_token_t()
        var tokLen = socklen_t(MemoryLayout<audit_token_t>.size)
        let tokRC = Darwin.getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &tokLen)
        guard tokRC == 0 else {
            throw ControlSocketError.peerAuthenticationFailed(
                "LOCAL_PEERTOKEN failed: \(errnoDescription(errno))"
            )
        }
        guard Int(tokLen) == MemoryLayout<audit_token_t>.size else {
            throw ControlSocketError.peerAuthenticationFailed(
                "LOCAL_PEERTOKEN returned unexpected size (\(tokLen))"
            )
        }

        let decoded = decodeAuditToken(token)
        guard decoded.euid == peerUID,
              decoded.egid == peerGID,
              decoded.pid == peerPID
        else {
            throw ControlSocketError.peerAuthenticationFailed(
                "LOCAL_PEERTOKEN credentials mismatch getpeereid/LOCAL_PEERPID"
            )
        }

        var tokenForPath = token
        let executablePath = try procPidPathStrict(auditToken: &tokenForPath)

        let identity = ControlSocketPeerIdentity(
            uid: peerUID,
            gid: peerGID,
            pid: peerPID,
            pidVersion: decoded.pidVersion,
            executablePath: executablePath
        )
        return (identity, token)
    }

    /// Verify peer credentials, sibling executable path, and optional `SecCode` validity (fail-closed).
    static func verifyPeer(
        fd: Int32,
        configuration: ControlSocketConfiguration
    ) throws -> ControlSocketPeerIdentity {
        let (peer, token) = try inspectPeer(fd: fd)

        let expectedUID = configuration.expectedPeerUID
        let expectedGID = configuration.expectedPeerGID
        let (protectedGID, overflow) = expectedUID.addingReportingOverflow(ControlSocketConstants.protectedGIDOffset)
        if overflow {
            throw ControlSocketError.peerAuthenticationFailed("UID overflow computing 60000 + uid")
        }

        guard peer.uid == expectedUID else {
            throw ControlSocketError.peerAuthenticationFailed(
                "peer uid \(peer.uid) does not match expected uid \(expectedUID)"
            )
        }
        guard peer.gid == expectedGID else {
            throw ControlSocketError.peerAuthenticationFailed(
                "peer gid \(peer.gid) does not match expected gid \(expectedGID)"
            )
        }
        guard peer.gid != protectedGID, expectedGID != protectedGID else {
            throw ControlSocketError.peerAuthenticationFailed(
                "protected app gid \(protectedGID) is forbidden on console-v2.sock"
            )
        }

        let allowlist: [String]
        if let configured = configuration.allowedPeerExecutablePaths {
            allowlist = configured
        } else if let sibling = configuration.gatewayExecutableURL?.path ?? siblingGatewayURL()?.path {
            allowlist = [sibling]
        } else {
            throw ControlSocketError.peerAuthenticationFailed(
                "unable to resolve expected sibling cfc-gateway executable path"
            )
        }

        guard !allowlist.isEmpty else {
            throw ControlSocketError.peerAuthenticationFailed("peer executable allowlist is empty")
        }
        let actualCanonical = canonicalizedPath(peer.executablePath)
        let pathMatched = allowlist.contains { allowed in
            peer.executablePath == allowed || actualCanonical == canonicalizedPath(allowed)
        }
        guard pathMatched else {
            throw ControlSocketError.peerAuthenticationFailed(
                "peer executable path is not the expected sibling cfc-gateway"
            )
        }

        if configuration.verifyPeerCodeSignature {
            try verifyPeerCodeSignature(auditToken: token)
        }

        return peer
    }

    private static func teamIdentifier(for code: SecCode) -> String? {
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess,
              let sc = staticCode
        else { return nil }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(
            sc,
            SecCSFlags(rawValue: kSecCSSigningInformation),
            &info
        ) == errSecSuccess,
              let dict = info as? [String: Any],
              let team = dict[kSecCodeInfoTeamIdentifier as String] as? String,
              !team.isEmpty
        else { return nil }
        return team
    }

    private static func verifyPeerCodeSignature(auditToken: audit_token_t) throws {
        let tokenData = withUnsafeBytes(of: auditToken) { Data($0) }
        let attributes: [CFString: Any] = [kSecGuestAttributeAudit: tokenData]
        var peerCode: SecCode?
        let copyStatus = SecCodeCopyGuestWithAttributes(nil, attributes as CFDictionary, [], &peerCode)
        guard copyStatus == errSecSuccess, let verifiedPeerCode = peerCode else {
            throw ControlSocketError.peerAuthenticationFailed(
                "SecCodeCopyGuestWithAttributes failed (OSStatus=\(copyStatus))"
            )
        }
        let validStatus = SecCodeCheckValidity(verifiedPeerCode, [], nil)
        guard validStatus == errSecSuccess else {
            throw ControlSocketError.peerAuthenticationFailed(
                "SecCodeCheckValidity failed (OSStatus=\(validStatus))"
            )
        }

        // If the console itself carries a Developer TeamIdentifier, require the peer to match it.
        var selfCode: SecCode?
        let selfStatus = SecCodeCopySelf([], &selfCode)
        guard selfStatus == errSecSuccess, let sc = selfCode else {
            throw ControlSocketError.peerAuthenticationFailed(
                "SecCodeCopySelf failed (OSStatus=\(selfStatus))"
            )
        }
        if let myTeam = teamIdentifier(for: sc) {
            let peerTeam = teamIdentifier(for: verifiedPeerCode)
            guard peerTeam == myTeam else {
                throw ControlSocketError.peerAuthenticationFailed(
                    "peer signing team mismatch"
                )
            }
        }
    }

    /// Spawn sibling `Contents/MacOS/cfc-gateway --service` detached using `posix_spawn`
    /// (`POSIX_SPAWN_SETSID | POSIX_SPAWN_CLOEXEC_DEFAULT`, stdio -> `/dev/null`, cwd -> `/`,
    /// stripped `DYLD_*` / `LD_*` / `PYTHON*` environment variables).
    static func spawnDetachedGateway(configuration: ControlSocketConfiguration) throws -> pid_t {
        guard let gatewayURL = configuration.gatewayExecutableURL ?? siblingGatewayURL() else {
            throw ControlSocketError.gatewayBinaryUnavailable("sibling cfc-gateway path unresolved")
        }
        let gatewayPath = gatewayURL.path
        guard !gatewayPath.isEmpty, !gatewayPath.utf8.contains(0) else {
            throw ControlSocketError.gatewayBinaryUnavailable("invalid gateway binary path")
        }

        var st = stat()
        guard Darwin.lstat(gatewayPath, &st) == 0 else {
            throw ControlSocketError.gatewayBinaryUnavailable(gatewayURL.lastPathComponent)
        }
        guard (st.st_mode & S_IFMT) == S_IFREG else {
            throw ControlSocketError.gatewayBinaryUnavailable(
                "\(gatewayURL.lastPathComponent) must be a regular file (symlinks rejected)"
            )
        }
        let myUID = getuid()
        guard st.st_uid == myUID || st.st_uid == 0 else {
            throw ControlSocketError.gatewayBinaryUnavailable(
                "\(gatewayURL.lastPathComponent) has unexpected owner uid \(st.st_uid)"
            )
        }
        guard (st.st_mode & 0o6022) == 0 else {
            throw ControlSocketError.gatewayBinaryUnavailable(
                "\(gatewayURL.lastPathComponent) has unsafe mode bits (setuid/setgid or group/world writable)"
            )
        }
        guard Darwin.access(gatewayPath, X_OK) == 0 else {
            throw ControlSocketError.gatewayBinaryUnavailable(
                "\(gatewayURL.lastPathComponent) is not executable"
            )
        }

        var argvStrings = [gatewayPath]
        if let customArgs = configuration.gatewayArguments {
            argvStrings.append(contentsOf: customArgs)
        } else {
            argvStrings.append("--service")
            if configuration.verifyIsolation {
                argvStrings.append("--verify-isolation")
            }
        }

        var envMap = ProcessInfo.processInfo.environment.filter { key, _ in
            !key.hasPrefix("DYLD_") && !key.hasPrefix("LD_") && !key.hasPrefix("PYTHON")
        }
        for (key, value) in configuration.gatewayEnvironmentOverrides {
            envMap[key] = value
        }
        let envStrings = envMap.map { "\($0.key)=\($0.value)" }

        var attr: posix_spawnattr_t?
        let initAttrRC = posix_spawnattr_init(&attr)
        guard initAttrRC == 0 else {
            throw ControlSocketError.gatewaySpawnFailed(
                errno: initAttrRC,
                detail: "posix_spawnattr_init: \(errnoDescription(initAttrRC))"
            )
        }
        defer { posix_spawnattr_destroy(&attr) }

        let spawnFlags: Int16 = Int16(POSIX_SPAWN_SETSID) | Int16(POSIX_SPAWN_CLOEXEC_DEFAULT)
        let setFlagsRC = posix_spawnattr_setflags(&attr, spawnFlags)
        guard setFlagsRC == 0 else {
            throw ControlSocketError.gatewaySpawnFailed(
                errno: setFlagsRC,
                detail: "posix_spawnattr_setflags: \(errnoDescription(setFlagsRC))"
            )
        }

        var fileActions: posix_spawn_file_actions_t?
        let initActionsRC = posix_spawn_file_actions_init(&fileActions)
        guard initActionsRC == 0 else {
            throw ControlSocketError.gatewaySpawnFailed(
                errno: initActionsRC,
                detail: "posix_spawn_file_actions_init: \(errnoDescription(initActionsRC))"
            )
        }
        defer { posix_spawn_file_actions_destroy(&fileActions) }

        for (targetFD, flags) in [(STDIN_FILENO, O_RDONLY), (STDOUT_FILENO, O_WRONLY), (STDERR_FILENO, O_WRONLY)] {
            let rc = posix_spawn_file_actions_addopen(&fileActions, targetFD, "/dev/null", flags, 0)
            guard rc == 0 else {
                throw ControlSocketError.gatewaySpawnFailed(
                    errno: rc,
                    detail: "posix_spawn_file_actions_addopen(\(targetFD)): \(errnoDescription(rc))"
                )
            }
        }
        let chdirRC = posix_spawn_file_actions_addchdir_np(&fileActions, "/")
        guard chdirRC == 0 else {
            throw ControlSocketError.gatewaySpawnFailed(
                errno: chdirRC,
                detail: "posix_spawn_file_actions_addchdir_np: \(errnoDescription(chdirRC))"
            )
        }

        var cArgv: [UnsafeMutablePointer<CChar>?] = []
        var cEnvp: [UnsafeMutablePointer<CChar>?] = []
        defer {
            for ptr in cArgv { free(ptr) }
            for ptr in cEnvp { free(ptr) }
        }
        cArgv.reserveCapacity(argvStrings.count + 1)
        for arg in argvStrings {
            guard let dup = strdup(arg) else {
                throw ControlSocketError.gatewaySpawnFailed(errno: ENOMEM, detail: "strdup(argv) failed")
            }
            cArgv.append(dup)
        }
        cArgv.append(nil)
        cEnvp.reserveCapacity(envStrings.count + 1)
        for entry in envStrings {
            guard let dup = strdup(entry) else {
                throw ControlSocketError.gatewaySpawnFailed(errno: ENOMEM, detail: "strdup(envp) failed")
            }
            cEnvp.append(dup)
        }
        cEnvp.append(nil)

        var childPID: pid_t = 0
        let rc = gatewayPath.withCString { pathPtr in
            cArgv.withUnsafeBufferPointer { argvBuf in
                cEnvp.withUnsafeBufferPointer { envpBuf in
                    posix_spawn(&childPID, pathPtr, &fileActions, &attr, argvBuf.baseAddress, envpBuf.baseAddress)
                }
            }
        }
        guard rc == 0, childPID > 1 else {
            throw ControlSocketError.gatewaySpawnFailed(errno: rc, detail: errnoDescription(rc))
        }
        return childPID
    }

    /// Write all bytes to a non-blocking `fd`, retrying `EINTR` and waiting on `POLLOUT`
    /// with a bounded deadline and immediate wakeup on `wakeFD` / `isClosed()`.
    static func writeAll(
        fd: Int32,
        wakeFD: Int32? = nil,
        isClosed: (() -> Bool)? = nil,
        data: Data,
        timeoutSeconds: TimeInterval = 5.0
    ) throws {
        let deadlineNs = monotonicNowNs() &+ durationToNs(timeoutSeconds, minimum: 0.1, fallback: 5.0)
        try data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var offset = 0
            while offset < raw.count {
                if isClosed?() == true {
                    throw ControlSocketError.disconnected("socket closed during write")
                }
                let written = Darwin.write(fd, base.advanced(by: offset), raw.count - offset)
                if written > 0 {
                    offset += written
                    continue
                }
                if written == 0 {
                    throw ControlSocketError.writeFailed(errno: EPIPE, detail: "unexpected zero-byte write")
                }
                let err = errno
                if err == EINTR {
                    continue
                }
                if err == EAGAIN || err == EWOULDBLOCK {
                    let now = monotonicNowNs()
                    if now >= deadlineNs {
                        throw ControlSocketError.writeFailed(errno: ETIMEDOUT, detail: "socket write timed out")
                    }
                    let remainMs = Int32(min(Int64(Int32.max), Int64((deadlineNs - now) / 1_000_000) + 1))
                    var pfds: [pollfd]
                    if let wakeFD, wakeFD >= 0 {
                        pfds = [
                            pollfd(fd: fd, events: Int16(POLLOUT), revents: 0),
                            pollfd(fd: wakeFD, events: Int16(POLLIN), revents: 0),
                        ]
                    } else {
                        pfds = [pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)]
                    }
                    let prc = Darwin.poll(&pfds, nfds_t(pfds.count), remainMs)
                    if prc < 0 {
                        let perr = errno
                        if perr == EINTR { continue }
                        throw ControlSocketError.writeFailed(errno: perr, detail: errnoDescription(perr))
                    }
                    if prc == 0 {
                        throw ControlSocketError.writeFailed(errno: ETIMEDOUT, detail: "socket write timed out")
                    }
                    if pfds.count > 1 && (pfds[1].revents & Int16(POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0 {
                        throw ControlSocketError.disconnected("socket closed during write")
                    }
                    if (pfds[0].revents & Int16(POLLNVAL)) != 0 {
                        throw ControlSocketError.writeFailed(errno: EBADF, detail: "invalid socket descriptor")
                    }
                    continue
                }
                throw ControlSocketError.writeFailed(errno: err, detail: errnoDescription(err))
            }
        }
    }

    /// Reap a detached child process asynchronously on exit so it never becomes a zombie.
    static func installAsyncReaper(for pid: pid_t) {
        var status: Int32 = 0
        if Darwin.waitpid(pid, &status, WNOHANG) != 0 {
            return
        }
        let source = DispatchSource.makeProcessSource(
            identifier: pid,
            eventMask: .exit,
            queue: DispatchQueue.global(qos: .utility)
        )
        source.setRegistrationHandler {
            var exitStatus: Int32 = 0
            if Darwin.waitpid(pid, &exitStatus, WNOHANG) != 0 {
                source.cancel()
            }
        }
        source.setEventHandler {
            var exitStatus: Int32 = 0
            _ = Darwin.waitpid(pid, &exitStatus, WNOHANG)
            source.cancel()
        }
        source.resume()
    }
}

// MARK: - Strict JSON Helpers

private enum ControlSocketJSON {
    static func strictBool(_ value: Any?) -> Bool? {
        guard let num = value as? NSNumber else { return nil }
        guard CFGetTypeID(num) == CFBooleanGetTypeID() else { return nil }
        return num.boolValue
    }

    static func strictUInt64(_ value: Any?) -> UInt64? {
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

    static func strictInt(_ value: Any?) -> Int? {
        guard let num = value as? NSNumber else { return nil }
        guard CFGetTypeID(num) != CFBooleanGetTypeID() else { return nil }
        if let dec = num as? NSDecimalNumber {
            var raw = dec.decimalValue
            guard !raw.isNaN else { return nil }
            var rounded = Decimal()
            NSDecimalRound(&rounded, &raw, 0, .plain)
            guard rounded == raw else { return nil }
            return Int(dec.stringValue)
        }
        if CFNumberIsFloatType(num) {
            return Int(exactly: num.doubleValue)
        }
        switch UInt8(bitPattern: num.objCType.pointee) {
        case UInt8(ascii: "C"), UInt8(ascii: "S"), UInt8(ascii: "I"), UInt8(ascii: "L"), UInt8(ascii: "Q"):
            return Int(exactly: num.uint64Value)
        default:
            return Int(exactly: num.int64Value)
        }
    }

    static func isValidSessionID(_ value: String) -> Bool {
        guard value.utf8.count == 32 else { return false }
        return value.utf8.allSatisfy { b in
            (b >= 0x30 && b <= 0x39) || (b >= 0x61 && b <= 0x66)
        }
    }

    /// Encode a single JSON string scalar (e.g. `"proxy.list"`).
    static func encodeJSONString(_ value: String) throws -> Data {
        let wrapped = try JSONSerialization.data(withJSONObject: [value], options: [.withoutEscapingSlashes])
        guard wrapped.count >= 2, wrapped.first == 0x5B, wrapped.last == 0x5D else {
            throw ControlSocketError.invalidPayload("failed to encode JSON string scalar")
        }
        return wrapped.subdata(in: 1..<(wrapped.count - 1))
    }

    /// Serialize caller `payload` dictionary into compact JSON bytes on the caller's thread
    /// (guaranteeing `Data: Sendable` before crossing into the serial write queue).
    static func encodeUserPayloadObject(_ payload: [String: Any]) throws -> Data {
        var filtered = payload
        filtered.removeValue(forKey: "v")
        filtered.removeValue(forKey: "id")
        filtered.removeValue(forKey: "action")
        filtered.removeValue(forKey: "session_id")
        if filtered.isEmpty {
            return Data([0x7B, 0x7D]) // "{}"
        }
        guard JSONSerialization.isValidJSONObject(filtered) else {
            throw ControlSocketError.invalidPayload("payload contains non-JSON value or non-finite number")
        }
        let data = try JSONSerialization.data(withJSONObject: filtered, options: [.withoutEscapingSlashes])
        guard data.count >= 2, data.first == 0x7B, data.last == 0x7D else {
            throw ControlSocketError.invalidPayload("payload did not serialize to a JSON object")
        }
        if data.contains(0x00) || data.contains(0x0A) {
            throw ControlSocketError.invalidPayload("serialized payload contains forbidden control bytes")
        }
        return data
    }

    /// Build a complete NDJSON v2 request line (including trailing `\n`), enforcing
    /// the 8 KiB normal limit and 768 KiB `proxy.import_preview` limit before writing.
    static func buildRequestFrame(
        id: UInt64,
        action: String,
        sessionID: String?,
        encodedPayloadObject: Data,
        maxNormalLineBytes: Int,
        maxImportPreviewLineBytes: Int
    ) throws -> Data {
        let isLargeAction = action == "proxy.import_preview"
            || action == "proxy.cm_import"
            || action == "traffic.set_policy"
            || action == "chain.import"
            || action == "chain.import_mihomo_yaml"
            || action == "policy_packs.apply"
        let rawLimit = isLargeAction ? maxImportPreviewLineBytes : maxNormalLineBytes
        let limit = max(0, rawLimit)
        let encodedAction = try encodeJSONString(action)

        let reserve = max(0, min(limit, encodedPayloadObject.count + 128))
        var line = Data(capacity: reserve)
        line.append(contentsOf: "{\"v\":".utf8)
        line.append(contentsOf: String(ControlSocketConstants.protocolVersion).utf8)
        line.append(contentsOf: ",\"id\":".utf8)
        line.append(contentsOf: String(id).utf8)
        line.append(contentsOf: ",\"action\":".utf8)
        line.append(encodedAction)
        if let sid = sessionID {
            let encodedSID = try encodeJSONString(sid)
            line.append(contentsOf: ",\"session_id\":".utf8)
            line.append(encodedSID)
        }
        if encodedPayloadObject.count > 2 {
            line.append(0x2C) // ','
            line.append(encodedPayloadObject.subdata(in: 1..<(encodedPayloadObject.count - 1)))
        }
        line.append(0x7D) // '}'

        if line.contains(0x00) || line.contains(0x0A) {
            throw ControlSocketError.invalidPayload("encoded NDJSON frame contains forbidden NUL or LF byte")
        }
        guard line.count <= limit else {
            throw ControlSocketError.frameTooLarge(byteCount: line.count, limit: limit)
        }
        line.append(0x0A) // '\n'
        return line
    }

    static func encodeJSONFragment(_ value: Any) -> Data? {
        if JSONSerialization.isValidJSONObject(value) {
            return try? JSONSerialization.data(withJSONObject: value, options: [.withoutEscapingSlashes])
        }
        guard let wrapped = try? JSONSerialization.data(withJSONObject: [value], options: [.withoutEscapingSlashes]),
              wrapped.count >= 2, wrapped.first == 0x5B, wrapped.last == 0x5D
        else { return nil }
        return wrapped.subdata(in: 1..<(wrapped.count - 1))
    }
}

// MARK: - Bounded NDJSON Line Reader (Shared Across Handshake & Read Loop)

/// Single-owner buffered NDJSON reader handed off once from handshake to the dedicated reader thread.
private final class BoundedLineReader: @unchecked Sendable {
    enum ReadResult {
        case line(Data)
        case eof
        case woken
        case timedOut
        case tooLong(Int)
        case ioError(Int32)
    }

    private var buffer = Data()
    private let maxLineBytes: Int
    private var chunk = [UInt8](repeating: 0, count: 8192)

    init(maxLineBytes: Int) {
        self.maxLineBytes = max(0, maxLineBytes)
    }

    /// Drain one complete `\n`-delimited line if already buffered, enforcing `maxLineBytes`.
    func popBufferedLine() -> ReadResult? {
        if let newlineIndex = buffer.firstIndex(of: 0x0A) {
            let lineLen = newlineIndex
            if lineLen > maxLineBytes {
                buffer.removeAll(keepingCapacity: false)
                return .tooLong(lineLen)
            }
            var line = Data(buffer[..<newlineIndex])
            buffer.removeSubrange(...newlineIndex)
            if line.last == 0x0D {
                line.removeLast()
            }
            return .line(line)
        }
        if buffer.count > maxLineBytes {
            let observed = buffer.count
            buffer.removeAll(keepingCapacity: false)
            return .tooLong(observed)
        }
        return nil
    }

    /// Read the next line from `fd`, optionally waking immediately on `wakeFD` or expiring at `deadlineNs`.
    func readNextLine(
        fd: Int32,
        wakeFD: Int32? = nil,
        deadlineNs: UInt64? = nil,
        shouldAbort: (() -> Bool)? = nil
    ) -> ReadResult {
        while true {
            if shouldAbort?() == true {
                return .woken
            }
            if let buffered = popBufferedLine() {
                return buffered
            }

            let timeoutMs: Int32
            if let deadlineNs {
                let now = ControlSocketPOSIX.monotonicNowNs()
                if now >= deadlineNs {
                    return .timedOut
                }
                let remainingMs = (deadlineNs - now) / 1_000_000
                timeoutMs = Int32(min(Int64(Int32.max), Int64(remainingMs) + 1))
            } else {
                timeoutMs = -1
            }

            var pfds: [pollfd]
            if let wakeFD, wakeFD >= 0 {
                pfds = [
                    pollfd(fd: fd, events: Int16(POLLIN), revents: 0),
                    pollfd(fd: wakeFD, events: Int16(POLLIN), revents: 0),
                ]
            } else {
                pfds = [pollfd(fd: fd, events: Int16(POLLIN), revents: 0)]
            }

            let prc = Darwin.poll(&pfds, nfds_t(pfds.count), timeoutMs)
            if prc < 0 {
                let err = errno
                if err == EINTR { continue }
                return .ioError(err)
            }
            if prc == 0 {
                return .timedOut
            }
            if pfds.count > 1 && (pfds[1].revents & Int16(POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0 {
                return .woken
            }
            if shouldAbort?() == true {
                return .woken
            }
            if (pfds[0].revents & Int16(POLLNVAL)) != 0 {
                return .ioError(EBADF)
            }

            let n = chunk.withUnsafeMutableBytes { raw -> Int in
                guard let base = raw.baseAddress else { return -1 }
                return Darwin.read(fd, base, raw.count)
            }
            if n > 0 {
                buffer.append(contentsOf: chunk.prefix(n))
                continue
            }
            if n == 0 {
                if !buffer.isEmpty {
                    if buffer.count > maxLineBytes {
                        let observed = buffer.count
                        buffer.removeAll(keepingCapacity: false)
                        return .tooLong(observed)
                    }
                    var trailing = buffer
                    buffer.removeAll(keepingCapacity: false)
                    if trailing.last == 0x0D { trailing.removeLast() }
                    return .line(trailing)
                }
                return .eof
            }
            let err = errno
            if err == EINTR || err == EAGAIN || err == EWOULDBLOCK {
                continue
            }
            return .ioError(err)
        }
    }
}

// MARK: - Pending Request & Event Dispatch Helpers

private final class PendingRequestBox: @unchecked Sendable {
    let action: String
    private let lock = NSLock()
    private var continuation: CheckedContinuation<ControlSocketReply, Error>?
    private var timeoutWorkItem: DispatchWorkItem?

    init(action: String, continuation: CheckedContinuation<ControlSocketReply, Error>) {
        self.action = action
        self.continuation = continuation
    }

    func attachTimeout(_ item: DispatchWorkItem) {
        lock.lock()
        let active = continuation != nil
        if active {
            timeoutWorkItem = item
        }
        lock.unlock()
        if !active {
            item.cancel()
        }
    }

    func resolve(with result: Result<ControlSocketReply, Error>) {
        lock.lock()
        let cont = continuation
        let timer = timeoutWorkItem
        continuation = nil
        timeoutWorkItem = nil
        lock.unlock()
        timer?.cancel()
        cont?.resume(with: result)
    }
}

private final class RequestCancellationSlot: @unchecked Sendable {
    private enum State {
        case initial
        case registered(id: UInt64, box: PendingRequestBox)
        case cancelledBeforeRegister
        case completed
    }

    private let lock = NSLock()
    private var state: State = .initial

    /// Attempt to transition `.initial -> .registered(id, box)`. Returns `false` if already cancelled.
    func tryRegister(id: UInt64, box: PendingRequestBox) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        switch state {
        case .initial:
            state = .registered(id: id, box: box)
            return true
        case .cancelledBeforeRegister, .registered, .completed:
            state = .completed
            return false
        }
    }

    /// Invoked from `withTaskCancellationHandler.onCancel`. Returns the registered `(id, box)` if in flight.
    func markCancelled() -> (id: UInt64, box: PendingRequestBox)? {
        lock.lock()
        defer { lock.unlock() }
        switch state {
        case .initial:
            state = .cancelledBeforeRegister
            return nil
        case .registered(let id, let box):
            state = .completed
            return (id, box)
        case .cancelledBeforeRegister, .completed:
            return nil
        }
    }

    func markCompleted() {
        lock.lock()
        state = .completed
        lock.unlock()
    }
}

/// Thread-safe holder for the `@MainActor` event callback, decoupled from `ControlSocketClient`
/// so the internal `AsyncStream` consumer task never forms a retain cycle.
private final class MainActorEventSink: @unchecked Sendable {
    private let lock = NSLock()
    private var handler: (@MainActor @Sendable (ControlSocketEvent) -> Void)?

    init(handler: (@MainActor @Sendable (ControlSocketEvent) -> Void)?) {
        self.handler = handler
    }

    func set(_ handler: (@MainActor @Sendable (ControlSocketEvent) -> Void)?) {
        lock.lock()
        self.handler = handler
        lock.unlock()
    }

    @MainActor func deliver(_ event: ControlSocketEvent) {
        lock.lock()
        let current = handler
        lock.unlock()
        current?(event)
    }
}

/// Ref-counted non-blocking wake pipe used to interrupt an in-flight `connect()` / handshake
/// immediately on Task cancellation or `disconnect()`.
private final class ConnectCancellationSignal: @unchecked Sendable {
    private let lock = NSLock()
    private var readFD: Int32 = -1
    private var writeFD: Int32 = -1
    private var signaled = false
    private var closed = false
    private var activeUsers = 0

    init() {
        var fds: [Int32] = [-1, -1]
        if Darwin.pipe(&fds) == 0 {
            var ok = true
            for pfd in fds {
                if Darwin.fcntl(pfd, F_SETFD, FD_CLOEXEC) != 0 { ok = false; break }
                let fl = Darwin.fcntl(pfd, F_GETFL, 0)
                if fl < 0 || Darwin.fcntl(pfd, F_SETFL, fl | O_NONBLOCK) != 0 { ok = false; break }
            }
            if ok {
                self.readFD = fds[0]
                self.writeFD = fds[1]
            } else {
                Darwin.close(fds[0])
                Darwin.close(fds[1])
            }
        }
    }

    deinit {
        closeNow()
    }

    var isSignaled: Bool {
        lock.lock()
        defer { lock.unlock() }
        return signaled
    }

    func signal() {
        lock.lock()
        let already = signaled
        signaled = true
        if !already, writeFD >= 0 {
            var byte: UInt8 = 1
            _ = Darwin.write(writeFD, &byte, 1)
        }
        lock.unlock()
    }

    func withReadFD<T>(_ body: (Int32?) throws -> T) rethrows -> T {
        lock.lock()
        let rfd: Int32?
        if !closed, readFD >= 0 {
            activeUsers += 1
            rfd = readFD
        } else {
            rfd = nil
        }
        lock.unlock()

        defer {
            if rfd != nil {
                var toClose: (Int32, Int32) = (-1, -1)
                lock.lock()
                activeUsers -= 1
                if closed && activeUsers == 0 {
                    toClose = (readFD, writeFD)
                    readFD = -1
                    writeFD = -1
                }
                lock.unlock()
                if toClose.0 >= 0 { Darwin.close(toClose.0) }
                if toClose.1 >= 0 { Darwin.close(toClose.1) }
            }
        }
        return try body(rfd)
    }

    func closeNow() {
        var toClose: (Int32, Int32) = (-1, -1)
        lock.lock()
        if !signaled, writeFD >= 0 {
            var byte: UInt8 = 1
            _ = Darwin.write(writeFD, &byte, 1)
        }
        signaled = true
        closed = true
        if activeUsers == 0 {
            toClose = (readFD, writeFD)
            readFD = -1
            writeFD = -1
        }
        lock.unlock()
        if toClose.0 >= 0 { Darwin.close(toClose.0) }
        if toClose.1 >= 0 { Darwin.close(toClose.1) }
    }
}

/// Active socket transport session owned by `ControlSocketClient`.
///
/// Decouples frame write serialization (`writeSerializeLock`) from FD lifecycle & shutdown
/// signaling (`fdLock`, never held across blocking I/O). Reference-counts active reader/writer
/// I/O scopes so descriptors are closed once and only once after all users exit, eliminating
/// shutdown deadlocks, double-close, and FD reuse races.
private final class SocketTransportSession: @unchecked Sendable {
    private let writeSerializeLock = NSLock()
    private let fdLock = NSLock()
    private var fd: Int32
    private var wakeReadFD: Int32
    private var wakeWriteFD: Int32
    private var closed = false
    private var readerStarted = false
    private var activeUsers = 0

    /// Takes ownership of `fd` (setting the caller's `fd` to `-1`) ONLY on success.
    /// On throw, `fd` remains owned by the caller so it is never double-closed.
    init(takingOwnershipOf fd: inout Int32) throws {
        var fds: [Int32] = [-1, -1]
        guard Darwin.pipe(&fds) == 0 else {
            let err = errno
            throw ControlSocketError.connectionFailed(
                errno: err,
                detail: "pipe failed: \(ControlSocketPOSIX.errnoDescription(err))"
            )
        }
        for pfd in fds {
            if Darwin.fcntl(pfd, F_SETFD, FD_CLOEXEC) != 0 {
                let err = errno
                Darwin.close(fds[0])
                Darwin.close(fds[1])
                throw ControlSocketError.connectionFailed(
                    errno: err,
                    detail: "pipe fcntl(FD_CLOEXEC) failed: \(ControlSocketPOSIX.errnoDescription(err))"
                )
            }
            let fl = Darwin.fcntl(pfd, F_GETFL, 0)
            if fl < 0 || Darwin.fcntl(pfd, F_SETFL, fl | O_NONBLOCK) != 0 {
                let err = errno
                Darwin.close(fds[0])
                Darwin.close(fds[1])
                throw ControlSocketError.connectionFailed(
                    errno: err,
                    detail: "pipe fcntl(O_NONBLOCK) failed: \(ControlSocketPOSIX.errnoDescription(err))"
                )
            }
        }
        self.fd = fd
        fd = -1
        self.wakeReadFD = fds[0]
        self.wakeWriteFD = fds[1]
    }

    deinit {
        var toClose: (Int32, Int32, Int32) = (-1, -1, -1)
        fdLock.lock()
        closed = true
        if activeUsers == 0 {
            toClose = (fd, wakeReadFD, wakeWriteFD)
            fd = -1
            wakeReadFD = -1
            wakeWriteFD = -1
        }
        fdLock.unlock()
        Self.closeDetachedDescriptors(toClose)
    }

    var isClosed: Bool {
        fdLock.lock()
        defer { fdLock.unlock() }
        return closed
    }

    /// Reserve reader FD ownership before exposing the session. Must be paired with `endReaderOwnership()`.
    func beginReaderOwnership() -> (fd: Int32, wakeReadFD: Int32)? {
        fdLock.lock()
        defer { fdLock.unlock() }
        guard !closed, !readerStarted, fd >= 0, wakeReadFD >= 0 else {
            return nil
        }
        readerStarted = true
        activeUsers += 1
        return (fd, wakeReadFD)
    }

    /// Release reader FD ownership after the reader loop terminates. Also signals shutdown so any
    /// concurrent writer wakes immediately, and closes descriptors if no writer remains active.
    func endReaderOwnership() {
        var toClose: (Int32, Int32, Int32) = (-1, -1, -1)
        fdLock.lock()
        if !closed {
            closed = true
            signalDescriptorsLocked()
        }
        activeUsers = max(0, activeUsers - 1)
        if activeUsers == 0 {
            toClose = detachDescriptorsLocked()
        }
        fdLock.unlock()
        Self.closeDetachedDescriptors(toClose)
    }

    func writeFrame(_ data: Data, timeoutSeconds: TimeInterval = 5.0) throws {
        writeSerializeLock.lock()
        defer { writeSerializeLock.unlock() }

        guard let borrowed = beginWriterOwnership() else {
            throw ControlSocketError.notConnected
        }
        defer { endWriterOwnership() }

        try ControlSocketPOSIX.writeAll(
            fd: borrowed.fd,
            wakeFD: borrowed.wakeReadFD,
            isClosed: { self.isClosed },
            data: data,
            timeoutSeconds: timeoutSeconds
        )
    }

    /// Immediately signal reader and any blocked writer to exit without acquiring `writeSerializeLock`
    /// and without closing descriptors out from under active I/O users.
    func signalShutdown() {
        var toClose: (Int32, Int32, Int32) = (-1, -1, -1)
        fdLock.lock()
        let alreadyClosed = closed
        closed = true
        if !alreadyClosed {
            signalDescriptorsLocked()
        }
        if activeUsers == 0 {
            toClose = detachDescriptorsLocked()
        }
        fdLock.unlock()
        Self.closeDetachedDescriptors(toClose)
    }

    private func beginWriterOwnership() -> (fd: Int32, wakeReadFD: Int32)? {
        fdLock.lock()
        defer { fdLock.unlock() }
        guard !closed, fd >= 0, wakeReadFD >= 0 else {
            return nil
        }
        activeUsers += 1
        return (fd, wakeReadFD)
    }

    private func endWriterOwnership() {
        var toClose: (Int32, Int32, Int32) = (-1, -1, -1)
        fdLock.lock()
        activeUsers = max(0, activeUsers - 1)
        if closed && activeUsers == 0 {
            toClose = detachDescriptorsLocked()
        }
        fdLock.unlock()
        Self.closeDetachedDescriptors(toClose)
    }

    /// Must be called with `fdLock` held. Both `shutdown(SHUT_RDWR)` and 1-byte `O_NONBLOCK`
    /// pipe `write` are non-blocking kernel calls.
    private func signalDescriptorsLocked() {
        if fd >= 0 {
            _ = Darwin.shutdown(fd, SHUT_RDWR)
        }
        if wakeWriteFD >= 0 {
            var byte: UInt8 = 1
            _ = Darwin.write(wakeWriteFD, &byte, 1)
        }
    }

    /// Must be called with `fdLock` held and `activeUsers == 0`.
    private func detachDescriptorsLocked() -> (Int32, Int32, Int32) {
        let detached = (fd, wakeReadFD, wakeWriteFD)
        fd = -1
        wakeReadFD = -1
        wakeWriteFD = -1
        return detached
    }

    private static func closeDetachedDescriptors(_ fds: (Int32, Int32, Int32)) {
        if fds.0 >= 0 { Darwin.close(fds.0) }
        if fds.1 >= 0 { Darwin.close(fds.1) }
        if fds.2 >= 0 { Darwin.close(fds.2) }
    }
}

// MARK: - ControlSocketClient

/// Native Darwin POSIX NDJSON v2 client for `~/Library/Application Support/ClashForClaude/console-v2.sock`.
///
/// Implements the full §10.2 & §10.3 transport contract:
/// - Validates private `0o700` support directory (`O_NOFOLLOW`, UID match).
/// - Connects to `console-v2.sock`; when unavailable, probes `guard.lock` via `flock(LOCK_EX | LOCK_NB)`:
///   - If held and `console-v1.sock` is actively listening -> reports `.legacyGatewayDetected` without touching 0.6.2.
///   - If free -> spawns sibling `Contents/MacOS/cfc-gateway --service` detached and retries up to 10s.
/// - Performs zero-subprocess Darwin peer auth (`getpeereid`, `LOCAL_PEERPID`, `LOCAL_PEERTOKEN`,
///   strict `proc_pidpath_audittoken`, and `SecCodeCopyGuestWithAttributes(kSecGuestAttributeAudit)`).
/// - Executes the NDJSON v2 `hello` handshake, captures `session_id`, tracks strictly monotonic
///   `id: UInt64` requests with 8 KiB / 768 KiB line caps, and dispatches all inbound events in
///   strict FIFO order on `@MainActor`.
public final class ControlSocketClient: @unchecked Sendable {
    public typealias MainActorEventHandler = @MainActor @Sendable (ControlSocketEvent) -> Void

    public let configuration: ControlSocketConfiguration

    private let stateLock = NSLock()
    private let writeQueue = DispatchQueue(label: "local.clashforclaude.control-socket.write", qos: .userInitiated)
    private let connectQueue = DispatchQueue(label: "local.clashforclaude.control-socket.connect", qos: .userInitiated)
    private let timeoutQueue = DispatchQueue(label: "local.clashforclaude.control-socket.timeout", qos: .utility)

    private var activeSession: SocketTransportSession?
    private var activeSessionToken: UInt64 = 0
    private var lifecycleGeneration: UInt64 = 0
    private var connecting: Bool = false
    private var activeConnectCancelSignal: ConnectCancellationSignal?
    private var currentAttachedInfo: ControlSocketAttachedInfo?
    private var nextRequestID: UInt64 = 0
    private var pendingRequests: [UInt64: PendingRequestBox] = [:]

    private let eventSink: MainActorEventSink
    private let eventContinuation: AsyncStream<ControlSocketEvent>.Continuation
    private let eventConsumerTask: Task<Void, Never>

    public init(
        configuration: ControlSocketConfiguration = .production(),
        onEvent: MainActorEventHandler? = nil
    ) {
        self.configuration = configuration
        let sink = MainActorEventSink(handler: onEvent)
        self.eventSink = sink

        var capturedContinuation: AsyncStream<ControlSocketEvent>.Continuation?
        let stream = AsyncStream<ControlSocketEvent>(bufferingPolicy: .unbounded) { continuation in
            capturedContinuation = continuation
        }
        self.eventContinuation = capturedContinuation!
        self.eventConsumerTask = Task { @MainActor in
            for await event in stream {
                sink.deliver(event)
            }
        }
    }

    deinit {
        disconnectInternal(notifyDisconnected: false, error: nil)
        eventContinuation.finish()
    }

    /// Replace or clear the `@MainActor` event handler.
    public func setEventHandler(_ handler: MainActorEventHandler?) {
        eventSink.set(handler)
    }

    public var isConnected: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return activeSession != nil && currentAttachedInfo != nil
    }

    public var sessionID: String? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return currentAttachedInfo?.sessionID
    }

    public var attachedInfo: ControlSocketAttachedInfo? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return currentAttachedInfo
    }

    public var peerIdentity: ControlSocketPeerIdentity? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return currentAttachedInfo?.peer
    }

    // MARK: - Public Static Inspection Utilities

    public static func currentExecutablePath() -> String? {
        ControlSocketPOSIX.currentExecutablePath()
    }

    public static func resolveSiblingGatewayURL() -> URL? {
        ControlSocketPOSIX.siblingGatewayURL()
    }

    public static func inspectPeer(fd: Int32) throws -> ControlSocketPeerIdentity {
        try ControlSocketPOSIX.inspectPeer(fd: fd).identity
    }

    public static func verifyPeer(
        fd: Int32,
        configuration: ControlSocketConfiguration
    ) throws -> ControlSocketPeerIdentity {
        try ControlSocketPOSIX.verifyPeer(fd: fd, configuration: configuration)
    }

    // MARK: - Connect & Handshake

    private enum BeginConnectResult {
        case alreadyConnected(ControlSocketAttachedInfo)
        case proceed(generation: UInt64, cancelSignal: ConnectCancellationSignal)
    }

    /// Connect to `console-v2.sock`, verify peer identity, and complete the NDJSON v2 `hello` handshake.
    ///
    /// If `console-v2.sock` is unavailable:
    /// - Probes `guard.lock` via non-blocking `flock(LOCK_EX | LOCK_NB)`.
    /// - If held and `console-v1.sock` is actively listening -> dispatches and throws `.legacyGatewayDetected`
    ///   without signaling or interfering with the running 0.6.2 gateway.
    /// - If free -> spawns sibling `Contents/MacOS/cfc-gateway --service` detached and retries
    ///   up to `configuration.connectTimeout` (default 10s).
    @discardableResult
    public func connect() async throws -> ControlSocketAttachedInfo {
        let connectGeneration: UInt64
        let cancelSignal: ConnectCancellationSignal
        switch try beginConnect() {
        case .alreadyConnected(let existing):
            return existing
        case .proceed(let gen, let signal):
            connectGeneration = gen
            cancelSignal = signal
        }
        defer { endConnect(cancelSignal) }

        try checkConnectStillValid(generation: connectGeneration, cancelSignal: cancelSignal)

        try await runOnConnectQueue {
            try ControlSocketPOSIX.ensurePrivateSupportDirectory(self.configuration.supportDirectory)
        }

        let startNs = ControlSocketPOSIX.monotonicNowNs()
        let timeoutNs = ControlSocketPOSIX.durationToNs(
            configuration.connectTimeout,
            minimum: 0.1,
            fallback: ControlSocketConstants.defaultConnectTimeout
        )
        let deadlineNs = startNs &+ timeoutNs
        let retryIntervalNs = ControlSocketPOSIX.durationToNs(
            configuration.retryInterval,
            minimum: 0.01,
            fallback: ControlSocketConstants.defaultRetryInterval
        )

        var spawnedGatewayPID: pid_t?
        defer {
            if let pid = spawnedGatewayPID {
                ControlSocketPOSIX.installAsyncReaper(for: pid)
            }
        }

        while true {
            try checkConnectStillValid(generation: connectGeneration, cancelSignal: cancelSignal)

            let attempt: ControlSocketPOSIX.ConnectAttempt = try await runOnConnectQueue {
                try ControlSocketPOSIX.tryConnectUnixSocket(at: self.configuration.consoleV2SocketURL)
            }

            switch attempt {
            case .connected(let fd):
                // Peer authentication + NDJSON v2 `hello` handshake run off cooperative threads.
                let handshakeOutcome: (
                    attached: ControlSocketAttachedInfo,
                    reader: BoundedLineReader,
                    session: SocketTransportSession
                )
                do {
                    handshakeOutcome = try await withTaskCancellationHandler {
                        try await runOnConnectQueue {
                            var ownedFD = fd
                            do {
                                return try cancelSignal.withReadFD { cancelReadFD in
                                    guard !cancelSignal.isSignaled else {
                                        throw ControlSocketError.disconnected("connect cancelled")
                                    }
                                    let peer = try ControlSocketPOSIX.verifyPeer(
                                        fd: ownedFD,
                                        configuration: self.configuration
                                    )
                                    let reader = BoundedLineReader(maxLineBytes: self.configuration.maxInboundLineBytes)
                                    let attached = try self.performHelloHandshake(
                                        fd: ownedFD,
                                        peer: peer,
                                        reader: reader,
                                        cancelWakeFD: cancelReadFD,
                                        isCancelled: { cancelSignal.isSignaled }
                                    )
                                    let session = try SocketTransportSession(takingOwnershipOf: &ownedFD)
                                    return (attached, reader, session)
                                }
                            } catch {
                                if ownedFD >= 0 {
                                    Darwin.close(ownedFD)
                                    ownedFD = -1
                                }
                                throw error
                            }
                        }
                    } onCancel: {
                        cancelSignal.signal()
                    }
                } catch {
                    if Task.isCancelled {
                        throw CancellationError()
                    }
                    throw error
                }

                // Atomically validate cancellation/disconnect generation, install session, reserve
                // reader FD ownership, and emit `.attached` BEFORE starting the reader thread.
                let installed = try installActiveSession(
                    session: handshakeOutcome.session,
                    attached: handshakeOutcome.attached,
                    connectGeneration: connectGeneration
                )

                startReaderThread(
                    session: handshakeOutcome.session,
                    readerFDs: installed.readerFDs,
                    sessionToken: installed.sessionToken,
                    reader: handshakeOutcome.reader
                )
                return handshakeOutcome.attached

            case .unavailable:
                try checkConnectStillValid(generation: connectGeneration, cancelSignal: cancelSignal)

                if let pid = spawnedGatewayPID {
                    // Check whether our spawned gateway exited early during startup.
                    let earlyExitStatus: Int32? = await runOnConnectQueueNoThrow {
                        var status: Int32 = 0
                        let waited = Darwin.waitpid(pid, &status, WNOHANG)
                        return waited == pid ? status : nil
                    }
                    if let status = earlyExitStatus {
                        spawnedGatewayPID = nil
                        // Re-check socket & guard.lock in case another gateway raced and won.
                        if case .connected(let racedFD) = try await runOnConnectQueue({
                            try ControlSocketPOSIX.tryConnectUnixSocket(at: self.configuration.consoleV2SocketURL)
                        }) {
                            Darwin.close(racedFD)
                            continue
                        }
                        let postProbe = try await runOnConnectQueue {
                            try ControlSocketPOSIX.probeGuardLock(in: self.configuration)
                        }
                        switch postProbe {
                        case .heldByLegacyGateway(let legacyInfo):
                            try checkConnectStillValid(generation: connectGeneration, cancelSignal: cancelSignal)
                            emitEvent(.legacyGatewayDetected(legacyInfo))
                            throw ControlSocketError.legacyGatewayDetected(legacyInfo)
                        case .heldByAnotherGateway:
                            // Another 0.7.0 gateway won the startup race and holds guard.lock while
                            // finishing bind; continue polling for console-v2.sock.
                            break
                        case .free:
                            throw ControlSocketError.gatewaySpawnExitedEarly(status: status)
                        }
                    }
                } else {
                    // Probe `guard.lock` once before attempting to spawn.
                    let lockState = try await runOnConnectQueue {
                        try ControlSocketPOSIX.probeGuardLock(in: self.configuration)
                    }
                    switch lockState {
                    case .heldByLegacyGateway(let legacyInfo):
                        try checkConnectStillValid(generation: connectGeneration, cancelSignal: cancelSignal)
                        emitEvent(.legacyGatewayDetected(legacyInfo))
                        throw ControlSocketError.legacyGatewayDetected(legacyInfo)

                    case .free:
                        try checkConnectStillValid(generation: connectGeneration, cancelSignal: cancelSignal)
                        if configuration.spawnIfUnavailable {
                            let pid = try await runOnConnectQueue {
                                try ControlSocketPOSIX.spawnDetachedGateway(configuration: self.configuration)
                            }
                            spawnedGatewayPID = pid
                        }

                    case .heldByAnotherGateway:
                        // Another 0.7.0 `cfc-gateway` is starting up or shutting down; keep polling.
                        break
                    }
                }

                let nowNs = ControlSocketPOSIX.monotonicNowNs()
                if nowNs >= deadlineNs {
                    throw ControlSocketError.connectTimedOut(configuration.connectTimeout)
                }
                let sleepNs = min(retryIntervalNs, deadlineNs - nowNs)
                try await Task.sleep(nanoseconds: sleepNs)
            }
        }
    }

    /// Gracefully disconnect from `console-v2.sock` and fail any in-flight requests.
    public func disconnect() {
        disconnectInternal(notifyDisconnected: true, error: nil)
    }

    // MARK: - Monotonic Request & Send APIs

    /// Send an NDJSON v2 request with a strictly monotonic `id: UInt64`, await the correlated
    /// `reply` frame, and enforce the 8 KiB / 768 KiB line caps and per-request timeout.
    public func request(
        action: String,
        payload: [String: Any] = [:],
        timeout: TimeInterval? = nil
    ) async throws -> ControlSocketReply {
        let effectiveTimeout = timeout ?? configuration.defaultRequestTimeout
        guard !action.isEmpty, action != "hello" else {
            throw ControlSocketError.invalidPayload(
                action.isEmpty ? "action must be non-empty" : "hello handshake is managed by connect()"
            )
        }
        guard effectiveTimeout.isFinite, effectiveTimeout > 0 else {
            throw ControlSocketError.invalidPayload("request timeout must be finite and positive")
        }

        // Serialize caller payload into Sendable Data before entering serial write queue.
        let encodedPayload = try ControlSocketJSON.encodeUserPayloadObject(payload)
        let maxNormal = configuration.maxNormalRequestLineBytes
        let maxPreview = configuration.maxImportPreviewRequestLineBytes
        let cancelSlot = RequestCancellationSlot()

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                let box = PendingRequestBox(action: action, continuation: continuation)

                writeQueue.async { [weak self] in
                    guard let self else {
                        cancelSlot.markCompleted()
                        box.resolve(with: .failure(ControlSocketError.disconnected("client deallocated")))
                        return
                    }

                    // Atomically verify connection, allocate strictly monotonic id, and register pending box.
                    self.stateLock.lock()
                    guard let session = self.activeSession,
                          let sid = self.currentAttachedInfo?.sessionID
                    else {
                        self.stateLock.unlock()
                        cancelSlot.markCompleted()
                        box.resolve(with: .failure(ControlSocketError.notConnected))
                        return
                    }

                    let candidateID = self.nextRequestID &+ 1
                    guard candidateID > self.nextRequestID else {
                        self.stateLock.unlock()
                        cancelSlot.markCompleted()
                        box.resolve(with: .failure(ControlSocketError.invalidPayload("request id overflow")))
                        return
                    }

                    let frame: Data
                    do {
                        frame = try ControlSocketJSON.buildRequestFrame(
                            id: candidateID,
                            action: action,
                            sessionID: sid,
                            encodedPayloadObject: encodedPayload,
                            maxNormalLineBytes: maxNormal,
                            maxImportPreviewLineBytes: maxPreview
                        )
                    } catch {
                        self.stateLock.unlock()
                        cancelSlot.markCompleted()
                        box.resolve(with: .failure(error))
                        return
                    }

                    guard cancelSlot.tryRegister(id: candidateID, box: box) else {
                        self.stateLock.unlock()
                        box.resolve(with: .failure(CancellationError()))
                        return
                    }

                    self.nextRequestID = candidateID
                    self.pendingRequests[candidateID] = box
                    self.stateLock.unlock()

                    let timeoutItem = DispatchWorkItem { [weak self] in
                        self?.timeoutPendingRequest(
                            id: candidateID,
                            expectedBox: box,
                            action: action,
                            timeout: effectiveTimeout
                        )
                    }
                    box.attachTimeout(timeoutItem)
                    self.timeoutQueue.asyncAfter(deadline: .now() + effectiveTimeout, execute: timeoutItem)

                    do {
                        try session.writeFrame(frame)
                    } catch {
                        let resolvedBox = self.takePendingRequest(id: candidateID, expectedBox: box)
                        cancelSlot.markCompleted()
                        let socketErr = (error as? ControlSocketError)
                            ?? ControlSocketError.disconnected(error.localizedDescription)
                        resolvedBox?.resolve(with: .failure(socketErr))
                        self.handleTransportFailure(session: session, error: socketErr)
                    }
                }
            }
        } onCancel: { [weak self] in
            if let registered = cancelSlot.markCancelled() {
                let pending = self?.takePendingRequest(id: registered.id, expectedBox: registered.box)
                pending?.resolve(with: .failure(CancellationError()))
            }
        }
    }

    /// Convenience typed RPC wrapper decoding the `reply.data` JSON payload into `T`.
    public func requestDecodable<T: Decodable>(
        _ type: T.Type,
        action: String,
        payload: [String: Any] = [:],
        timeout: TimeInterval? = nil,
        decoder: JSONDecoder = JSONDecoder()
    ) async throws -> T {
        let reply = try await request(action: action, payload: payload, timeout: timeout)
        return try reply.decodeData(type, decoder: decoder)
    }

    /// Non-blocking fire-and-forget NDJSON v2 command send preserving strict monotonic `id: UInt64`
    /// wire order and enforcing the 8 KiB / 768 KiB line caps.
    ///
    /// Validates action, JSON payload, connection state, and frame size synchronously without
    /// blocking the caller (safe to invoke directly on `@MainActor`), then performs the socket
    /// write asynchronously on the serial `writeQueue`. Asynchronous transport errors trigger
    /// session teardown and `.disconnected(...)` delivery.
    public func send(action: String, payload: [String: Any] = [:]) throws {
        guard !action.isEmpty, action != "hello" else {
            throw ControlSocketError.invalidPayload(
                action.isEmpty ? "action must be non-empty" : "hello handshake is managed by connect()"
            )
        }
        let encodedPayload = try ControlSocketJSON.encodeUserPayloadObject(payload)
        let maxNormal = configuration.maxNormalRequestLineBytes
        let maxPreview = configuration.maxImportPreviewRequestLineBytes

        stateLock.lock()
        guard let expectedSession = activeSession,
              let expectedSID = currentAttachedInfo?.sessionID
        else {
            stateLock.unlock()
            throw ControlSocketError.notConnected
        }
        let expectedToken = activeSessionToken
        let previewID = max(nextRequestID &+ 1, 2)
        stateLock.unlock()

        // Validate frame length synchronously before returning to the caller.
        _ = try ControlSocketJSON.buildRequestFrame(
            id: previewID,
            action: action,
            sessionID: expectedSID,
            encodedPayloadObject: encodedPayload,
            maxNormalLineBytes: maxNormal,
            maxImportPreviewLineBytes: maxPreview
        )

        writeQueue.async { [weak self] in
            guard let self else { return }
            self.stateLock.lock()
            guard let session = self.activeSession,
                  session === expectedSession,
                  self.activeSessionToken == expectedToken,
                  let sid = self.currentAttachedInfo?.sessionID
            else {
                self.stateLock.unlock()
                return
            }
            let candidateID = self.nextRequestID &+ 1
            guard candidateID > self.nextRequestID else {
                self.stateLock.unlock()
                return
            }
            let frame: Data
            do {
                frame = try ControlSocketJSON.buildRequestFrame(
                    id: candidateID,
                    action: action,
                    sessionID: sid,
                    encodedPayloadObject: encodedPayload,
                    maxNormalLineBytes: maxNormal,
                    maxImportPreviewLineBytes: maxPreview
                )
            } catch {
                self.stateLock.unlock()
                let msg = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
                self.emitEventIfCurrent(.error(code: .frameTooLarge, message: msg), sessionToken: expectedToken)
                return
            }
            self.nextRequestID = candidateID
            self.stateLock.unlock()

            do {
                try session.writeFrame(frame)
            } catch {
                let socketErr = (error as? ControlSocketError)
                    ?? ControlSocketError.disconnected(error.localizedDescription)
                self.handleTransportFailure(session: session, error: socketErr)
            }
        }
    }

    /// Convenience non-blocking fire-and-forget send matching `GuardModel.send(_:target:)`.
    public func send(action: String, target: String?) throws {
        var payload: [String: Any] = [:]
        if let target {
            payload["target"] = target
        }
        try send(action: action, payload: payload)
    }

    /// Non-blocking async NDJSON v2 command send that suspends until the frame is written to the
    /// socket on `writeQueue` (without blocking `@MainActor` or cooperative threads).
    public func sendAsync(
        action: String,
        payload: [String: Any] = [:],
        timeout: TimeInterval = 5.0
    ) async throws {
        guard !action.isEmpty, action != "hello" else {
            throw ControlSocketError.invalidPayload(
                action.isEmpty ? "action must be non-empty" : "hello handshake is managed by connect()"
            )
        }
        guard timeout.isFinite, timeout > 0 else {
            throw ControlSocketError.invalidPayload("send timeout must be finite and positive")
        }
        let encodedPayload = try ControlSocketJSON.encodeUserPayloadObject(payload)
        let maxNormal = configuration.maxNormalRequestLineBytes
        let maxPreview = configuration.maxImportPreviewRequestLineBytes

        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            writeQueue.async { [weak self] in
                guard let self else {
                    continuation.resume(throwing: ControlSocketError.disconnected("client deallocated"))
                    return
                }
                self.stateLock.lock()
                guard let session = self.activeSession,
                      let sid = self.currentAttachedInfo?.sessionID
                else {
                    self.stateLock.unlock()
                    continuation.resume(throwing: ControlSocketError.notConnected)
                    return
                }
                let candidateID = self.nextRequestID &+ 1
                guard candidateID > self.nextRequestID else {
                    self.stateLock.unlock()
                    continuation.resume(throwing: ControlSocketError.invalidPayload("request id overflow"))
                    return
                }
                let frame: Data
                do {
                    frame = try ControlSocketJSON.buildRequestFrame(
                        id: candidateID,
                        action: action,
                        sessionID: sid,
                        encodedPayloadObject: encodedPayload,
                        maxNormalLineBytes: maxNormal,
                        maxImportPreviewLineBytes: maxPreview
                    )
                } catch {
                    self.stateLock.unlock()
                    continuation.resume(throwing: error)
                    return
                }
                self.nextRequestID = candidateID
                self.stateLock.unlock()

                do {
                    try session.writeFrame(frame, timeoutSeconds: timeout)
                    continuation.resume(returning: ())
                } catch {
                    let socketErr = (error as? ControlSocketError)
                        ?? ControlSocketError.disconnected(error.localizedDescription)
                    self.handleTransportFailure(session: session, error: socketErr)
                    continuation.resume(throwing: socketErr)
                }
            }
        }
    }

    public func sendAsync(action: String, target: String?, timeout: TimeInterval = 5.0) async throws {
        var payload: [String: Any] = [:]
        if let target {
            payload["target"] = target
        }
        try await sendAsync(action: action, payload: payload, timeout: timeout)
    }

    // MARK: - Internal Handshake, Reader Loop & Routing

    private func performHelloHandshake(
        fd: Int32,
        peer: ControlSocketPeerIdentity,
        reader: BoundedLineReader,
        cancelWakeFD: Int32?,
        isCancelled: @escaping () -> Bool
    ) throws -> ControlSocketAttachedInfo {
        let helloPayload: [String: Any] = [
            "console_version": configuration.consoleVersion,
            "capabilities": configuration.capabilities,
        ]
        let encodedPayload = try ControlSocketJSON.encodeUserPayloadObject(helloPayload)
        let helloFrame = try ControlSocketJSON.buildRequestFrame(
            id: 1,
            action: "hello",
            sessionID: nil,
            encodedPayloadObject: encodedPayload,
            maxNormalLineBytes: configuration.maxNormalRequestLineBytes,
            maxImportPreviewLineBytes: configuration.maxImportPreviewRequestLineBytes
        )
        let handshakeTimeout = ControlSocketPOSIX.sanitizedDuration(
            configuration.handshakeTimeout,
            minimum: 0.1,
            fallback: ControlSocketConstants.defaultHandshakeTimeout
        )
        try ControlSocketPOSIX.writeAll(
            fd: fd,
            wakeFD: cancelWakeFD,
            isClosed: isCancelled,
            data: helloFrame,
            timeoutSeconds: handshakeTimeout
        )

        let deadlineNs = ControlSocketPOSIX.monotonicNowNs()
            &+ ControlSocketPOSIX.durationToNs(
                configuration.handshakeTimeout,
                minimum: 0.1,
                fallback: ControlSocketConstants.defaultHandshakeTimeout
            )

        while true {
            switch reader.readNextLine(
                fd: fd,
                wakeFD: cancelWakeFD,
                deadlineNs: deadlineNs,
                shouldAbort: isCancelled
            ) {
            case .line(let line):
                if line.isEmpty { continue }
                if line.contains(0x00) {
                    throw ControlSocketError.handshakeFailed("embedded NUL byte in handshake frame")
                }
                guard let obj = (try? JSONSerialization.jsonObject(with: line)) as? [String: Any] else {
                    throw ControlSocketError.handshakeFailed("malformed JSON during hello handshake")
                }
                guard ControlSocketJSON.strictInt(obj["v"]) == ControlSocketConstants.protocolVersion else {
                    throw ControlSocketError.handshakeFailed("unexpected protocol version in handshake response")
                }
                guard let eventName = obj["event"] as? String else {
                    throw ControlSocketError.handshakeFailed("missing event field in handshake response")
                }
                if eventName == "reply" {
                    let codeStr = obj["code"] as? String ?? "E_UNAUTHORIZED"
                    let message = obj["error"] as? String ?? "hello rejected"
                    throw ControlSocketError.handshakeFailed("\(codeStr): \(message)")
                }
                if eventName == "error" || eventName == "fatal" {
                    let message = obj["message"] as? String ?? "handshake error"
                    throw ControlSocketError.handshakeFailed(message)
                }
                guard eventName == "attached" else {
                    throw ControlSocketError.handshakeFailed("expected 'attached' event, got '\(eventName)'")
                }
                guard ControlSocketJSON.strictInt(obj["protocol"]) == ControlSocketConstants.protocolVersion else {
                    throw ControlSocketError.handshakeFailed("server protocol != 2")
                }
                if let respID = obj["id"], ControlSocketJSON.strictUInt64(respID) != 1 {
                    throw ControlSocketError.handshakeFailed("attached reply id mismatch")
                }
                guard let sid = obj["session_id"] as? String,
                      ControlSocketJSON.isValidSessionID(sid)
                else {
                    throw ControlSocketError.handshakeFailed("invalid or missing 32-hex session_id")
                }
                let gwVersion = obj["gateway_version"] as? String ?? ""
                let gwPID: pid_t
                if let rawPID = obj["gateway_pid"] {
                    guard let parsedInt = ControlSocketJSON.strictInt(rawPID),
                          let parsedPID = Int32(exactly: parsedInt),
                          parsedPID > 1
                    else {
                        throw ControlSocketError.handshakeFailed("invalid gateway_pid in attached event")
                    }
                    guard parsedPID == peer.pid else {
                        throw ControlSocketError.handshakeFailed(
                            "gateway_pid \(parsedPID) does not match kernel peer pid \(peer.pid)"
                        )
                    }
                    gwPID = parsedPID
                } else {
                    gwPID = peer.pid
                }
                let expAllowed = ControlSocketJSON.strictBool(obj["experimental_builtin_allowed"]) ?? false
                let dnsVerified = ControlSocketJSON.strictBool(obj["dns_capture_verified"]) ?? false

                return ControlSocketAttachedInfo(
                    protocolVersion: ControlSocketConstants.protocolVersion,
                    sessionID: sid,
                    gatewayVersion: gwVersion,
                    gatewayPID: gwPID,
                    experimentalBuiltinAllowed: expAllowed,
                    dnsCaptureVerified: dnsVerified,
                    peer: peer
                )

            case .eof:
                throw ControlSocketError.handshakeFailed("unexpected EOF before attached response")
            case .timedOut:
                throw ControlSocketError.handshakeFailed("hello handshake timed out")
            case .tooLong(let observed):
                throw ControlSocketError.frameTooLarge(
                    byteCount: observed,
                    limit: configuration.maxInboundLineBytes
                )
            case .ioError(let err):
                throw ControlSocketError.handshakeFailed(
                    "I/O error during handshake: \(ControlSocketPOSIX.errnoDescription(err))"
                )
            case .woken:
                throw ControlSocketError.disconnected("handshake cancelled")
            }
        }
    }

    private func startReaderThread(
        session: SocketTransportSession,
        readerFDs: (fd: Int32, wakeReadFD: Int32),
        sessionToken: UInt64,
        reader: BoundedLineReader
    ) {
        let thread = Thread { [weak self] in
            var disconnectError: ControlSocketError?
            var explicitShutdown = false
            let fd = readerFDs.fd
            let wakeFD = readerFDs.wakeReadFD

            loop: while true {
                if session.isClosed {
                    explicitShutdown = true
                    break loop
                }
                switch reader.readNextLine(
                    fd: fd,
                    wakeFD: wakeFD,
                    deadlineNs: nil,
                    shouldAbort: { session.isClosed }
                ) {
                case .line(let line):
                    if session.isClosed {
                        explicitShutdown = true
                        break loop
                    }
                    if line.isEmpty { continue }
                    if line.contains(0x00) {
                        disconnectError = .disconnected("embedded NUL byte in server NDJSON frame")
                        break loop
                    }
                    guard let self else { break loop }
                    self.handleInboundLine(line, sessionToken: sessionToken)

                case .woken:
                    explicitShutdown = true
                    break loop

                case .eof:
                    disconnectError = .disconnected("gateway closed console-v2.sock")
                    break loop

                case .tooLong(let observed):
                    let limit = self?.configuration.maxInboundLineBytes ?? ControlSocketConstants.maxInboundLineBytes
                    disconnectError = .frameTooLarge(byteCount: observed, limit: limit)
                    break loop

                case .ioError(let err):
                    disconnectError = .disconnected(
                        "socket read failed (errno=\(err)): \(ControlSocketPOSIX.errnoDescription(err))"
                    )
                    break loop

                case .timedOut:
                    continue
                }
            }

            session.endReaderOwnership()

            guard let self else { return }
            if !explicitShutdown {
                self.finishSessionIfCurrent(
                    sessionToken: sessionToken,
                    notifyDisconnected: true,
                    error: disconnectError
                )
            }
        }
        thread.name = "local.clashforclaude.control-socket.reader"
        thread.qualityOfService = .userInitiated
        thread.start()
    }

    private func handleInboundLine(_ line: Data, sessionToken: UInt64) {
        guard let obj = (try? JSONSerialization.jsonObject(with: line)) as? [String: Any] else {
            return
        }
        guard ControlSocketJSON.strictInt(obj["v"]) == ControlSocketConstants.protocolVersion,
              let eventName = obj["event"] as? String
        else {
            return
        }

        switch eventName {
        case "reply":
            handleReplyFrame(obj: obj, rawLine: line, sessionToken: sessionToken)

        case "status":
            emitEventIfCurrent(.status(line), sessionToken: sessionToken)

        case "setup":
            emitEventIfCurrent(.setup(line), sessionToken: sessionToken)

        case "info":
            let message = obj["message"] as? String ?? ""
            let authorized = ControlSocketJSON.strictBool(obj["authorized"])
            emitEventIfCurrent(.info(message: message, authorized: authorized), sessionToken: sessionToken)

        case "error":
            let code = (obj["code"] as? String).map { ControlSocketRPCErrorCode(wireValue: $0) }
            let message = obj["message"] as? String ?? ""
            emitEventIfCurrent(.error(code: code, message: message), sessionToken: sessionToken)

        case "replace":
            let version = obj["version"] as? String ?? ""
            emitEventIfCurrent(.replace(version: version), sessionToken: sessionToken)

        case "fatal":
            let message = obj["message"] as? String ?? "网关异常退出"
            emitEventIfCurrent(.fatal(message: message), sessionToken: sessionToken)

        default:
            break
        }
    }

    private func handleReplyFrame(obj: [String: Any], rawLine: Data, sessionToken: UInt64) {
        guard let id = ControlSocketJSON.strictUInt64(obj["id"]) else {
            return
        }
        let action = obj["action"] as? String
        let ok = ControlSocketJSON.strictBool(obj["ok"]) ?? false

        stateLock.lock()
        guard activeSessionToken == sessionToken, activeSession != nil else {
            stateLock.unlock()
            return
        }
        let pending = pendingRequests.removeValue(forKey: id)
        if pending == nil {
            // Deliver unmatched replies under stateLock to preserve strict FIFO ordering with disconnect.
            if ok {
                let rawData = obj["data"].flatMap { ControlSocketJSON.encodeJSONFragment($0) }
                let reply = ControlSocketReply(
                    id: id,
                    action: action,
                    ok: true,
                    rawLineData: rawLine,
                    rawData: rawData
                )
                eventContinuation.yield(.unmatchedReply(reply))
            } else {
                let codeStr = obj["code"] as? String ?? "E_HELPER_REJECTED"
                let message = obj["error"] as? String ?? ""
                let retryAfterMs = ControlSocketJSON.strictUInt64(obj["retry_after_ms"])
                let rpcErr = ControlSocketRPCError(
                    id: id,
                    action: action,
                    code: ControlSocketRPCErrorCode(wireValue: codeStr),
                    message: message,
                    retryAfterMs: retryAfterMs
                )
                eventContinuation.yield(.unmatchedRPCError(rpcErr))
            }
            stateLock.unlock()
            return
        }
        stateLock.unlock()

        if ok {
            let rawData = obj["data"].flatMap { ControlSocketJSON.encodeJSONFragment($0) }
            let reply = ControlSocketReply(
                id: id,
                action: action,
                ok: true,
                rawLineData: rawLine,
                rawData: rawData
            )
            pending?.resolve(with: .success(reply))
        } else {
            let codeStr = obj["code"] as? String ?? "E_HELPER_REJECTED"
            let message = obj["error"] as? String ?? ""
            let retryAfterMs = ControlSocketJSON.strictUInt64(obj["retry_after_ms"])
            let rpcErr = ControlSocketRPCError(
                id: id,
                action: action,
                code: ControlSocketRPCErrorCode(wireValue: codeStr),
                message: message,
                retryAfterMs: retryAfterMs
            )
            pending?.resolve(with: .failure(ControlSocketError.rpcError(rpcErr)))
        }
    }

    private func takePendingRequest(id: UInt64, expectedBox: PendingRequestBox) -> PendingRequestBox? {
        stateLock.lock()
        defer { stateLock.unlock() }
        guard pendingRequests[id] === expectedBox else {
            return nil
        }
        return pendingRequests.removeValue(forKey: id)
    }

    private func timeoutPendingRequest(
        id: UInt64,
        expectedBox: PendingRequestBox,
        action: String,
        timeout: TimeInterval
    ) {
        guard let box = takePendingRequest(id: id, expectedBox: expectedBox) else { return }
        box.resolve(with: .failure(ControlSocketError.requestTimedOut(id: id, action: action, timeout: timeout)))
    }

    private func handleTransportFailure(session: SocketTransportSession, error: ControlSocketError) {
        stateLock.lock()
        guard activeSession === session else {
            stateLock.unlock()
            return
        }
        let token = activeSessionToken
        stateLock.unlock()
        finishSessionIfCurrent(sessionToken: token, notifyDisconnected: true, error: error)
    }

    private func disconnectInternal(notifyDisconnected: Bool, error: ControlSocketError?) {
        stateLock.lock()
        lifecycleGeneration &+= 1
        let connectSignal = activeConnectCancelSignal
        let session = activeSession
        let pending = Array(pendingRequests.values)
        activeSession = nil
        currentAttachedInfo = nil
        nextRequestID = 0
        pendingRequests.removeAll()
        if notifyDisconnected && session != nil {
            eventContinuation.yield(.disconnected(error))
        }
        stateLock.unlock()

        connectSignal?.signal()
        session?.signalShutdown()
        let failure = error ?? ControlSocketError.disconnected("client disconnected")
        for box in pending {
            box.resolve(with: .failure(failure))
        }
    }

    private func finishSessionIfCurrent(
        sessionToken: UInt64,
        notifyDisconnected: Bool,
        error: ControlSocketError?
    ) {
        stateLock.lock()
        guard activeSessionToken == sessionToken, let session = activeSession else {
            stateLock.unlock()
            return
        }
        let pending = Array(pendingRequests.values)
        activeSession = nil
        currentAttachedInfo = nil
        nextRequestID = 0
        pendingRequests.removeAll()
        if notifyDisconnected {
            eventContinuation.yield(.disconnected(error))
        }
        stateLock.unlock()

        session.signalShutdown()
        let failure = error ?? ControlSocketError.disconnected("connection closed")
        for box in pending {
            box.resolve(with: .failure(failure))
        }
    }

    private func emitEvent(_ event: ControlSocketEvent) {
        eventContinuation.yield(event)
    }

    private func emitEventIfCurrent(_ event: ControlSocketEvent, sessionToken: UInt64) {
        stateLock.lock()
        if activeSessionToken == sessionToken && activeSession != nil {
            eventContinuation.yield(event)
        }
        stateLock.unlock()
    }

    private func beginConnect() throws -> BeginConnectResult {
        stateLock.lock()
        defer { stateLock.unlock() }
        if let existing = currentAttachedInfo, activeSession != nil {
            return .alreadyConnected(existing)
        }
        if connecting {
            throw ControlSocketError.connectionFailed(errno: EALREADY, detail: "connect already in progress")
        }
        connecting = true
        let signal = ConnectCancellationSignal()
        activeConnectCancelSignal = signal
        return .proceed(generation: lifecycleGeneration, cancelSignal: signal)
    }

    private func endConnect(_ cancelSignal: ConnectCancellationSignal) {
        stateLock.lock()
        connecting = false
        if activeConnectCancelSignal === cancelSignal {
            activeConnectCancelSignal = nil
        }
        stateLock.unlock()
        cancelSignal.closeNow()
    }

    private func checkConnectStillValid(
        generation: UInt64,
        cancelSignal: ConnectCancellationSignal
    ) throws {
        try Task.checkCancellation()
        stateLock.lock()
        let valid = (lifecycleGeneration == generation) && !cancelSignal.isSignaled
        stateLock.unlock()
        if !valid {
            throw ControlSocketError.disconnected("disconnected during connect")
        }
    }

    private func installActiveSession(
        session: SocketTransportSession,
        attached: ControlSocketAttachedInfo,
        connectGeneration: UInt64
    ) throws -> (sessionToken: UInt64, readerFDs: (fd: Int32, wakeReadFD: Int32)) {
        stateLock.lock()
        if Task.isCancelled {
            stateLock.unlock()
            session.signalShutdown()
            throw CancellationError()
        }
        guard lifecycleGeneration == connectGeneration else {
            stateLock.unlock()
            session.signalShutdown()
            throw ControlSocketError.disconnected("disconnected during connect")
        }
        guard let readerFDs = session.beginReaderOwnership() else {
            stateLock.unlock()
            session.signalShutdown()
            throw ControlSocketError.disconnected("session closed before activation")
        }
        activeSessionToken &+= 1
        let token = activeSessionToken
        activeSession = session
        currentAttachedInfo = attached
        nextRequestID = 1 // ID 1 was consumed by `hello`
        // Emit `.attached` atomically before returning so the reader thread can never deliver
        // post-handshake frames or `.disconnected` ahead of `.attached`.
        eventContinuation.yield(.attached(attached))
        stateLock.unlock()
        return (token, readerFDs)
    }

    private func runOnConnectQueue<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            connectQueue.async {
                do {
                    continuation.resume(returning: try work())
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    private func runOnConnectQueueNoThrow<T: Sendable>(_ work: @escaping @Sendable () -> T) async -> T {
        await withCheckedContinuation { continuation in
            connectQueue.async {
                continuation.resume(returning: work())
            }
        }
    }
}

// MARK: - Console v2 Zero-Credential DTOs (Slots, Chains, Egress Pinning, IP Hygiene, Shield, Policy Packs)

public enum JSONValue: Codable, Equatable, Sendable {
    case null
    case bool(Bool)
    case int(Int64)
    case double(Double)
    case string(String)
    case array([JSONValue])
    case object([String: JSONValue])

    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() {
            self = .null
        } else if let b = try? c.decode(Bool.self) {
            self = .bool(b)
        } else if let i = try? c.decode(Int64.self) {
            self = .int(i)
        } else if let d = try? c.decode(Double.self) {
            self = .double(d)
        } else if let s = try? c.decode(String.self) {
            self = .string(s)
        } else if let arr = try? c.decode([JSONValue].self) {
            self = .array(arr)
        } else if let obj = try? c.decode([String: JSONValue].self) {
            self = .object(obj)
        } else {
            throw DecodingError.dataCorruptedError(in: c, debugDescription: "Unsupported JSON value")
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .null: try c.encodeNil()
        case .bool(let b): try c.encode(b)
        case .int(let i): try c.encode(i)
        case .double(let d): try c.encode(d)
        case .string(let s): try c.encode(s)
        case .array(let arr): try c.encode(arr)
        case .object(let obj): try c.encode(obj)
        }
    }

    public func prettyJSONString() -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        guard let data = try? encoder.encode(self),
              let str = String(data: data, encoding: .utf8)
        else { return "{}" }
        return str
    }
}

public enum SlotTierKind: String, Codable, Equatable, CaseIterable, Identifiable, Sendable {
    case highRiskClean = "high_risk_clean"
    case standard = "standard"
    case quarantine = "quarantine"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .highRiskClean: return "高净值洁净"
        case .standard: return "标准"
        case .quarantine: return "隔离冷却"
        }
    }
}

public enum SlotStatusKind: String, Codable, Equatable, Sendable {
    case stopped = "stopped"
    case running = "running"
    case revoked = "revoked"
    case error = "error"

    public var displayName: String {
        switch self {
        case .stopped: return "已停止"
        case .running: return "运行中"
        case .revoked: return "已熔断"
        case .error: return "异常"
        }
    }
}

public enum AntiLocationLevelKind: String, Codable, Equatable, CaseIterable, Identifiable, Sendable {
    case off = "off"
    case standard = "standard"
    case paranoid = "paranoid"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .off: return "关闭"
        case .standard: return "标准防定位"
        case .paranoid: return "偏执级屏蔽"
        }
    }
}

public enum IpHealthStateKind: String, Codable, Equatable, CaseIterable, Sendable {
    case unverified = "unverified"
    case healthy = "healthy"
    case geoDrifted = "geo_drifted"
    case compromised = "compromised"
    case quarantined = "quarantined"
    case recoveryPending = "recovery_pending"

    public var displayName: String {
        switch self {
        case .unverified: return "未验证"
        case .healthy: return "健康"
        case .geoDrifted: return "区域漂移"
        case .compromised: return "已污染"
        case .quarantined: return "隔离冷却"
        case .recoveryPending: return "待恢复"
        }
    }
}

public struct EgressPinPolicyDTO: Codable, Equatable, Sendable {
    public var exactIps: [String]
    public var allowedCidrs: [String]
    public var allowedAsns: [String]
    public var allowedCountries: [String]
    public var blockedCountries: [String]
    public var allowedCities: [String]
    public var forbidDatacenter: Bool
    public var requireDnsCountryMatch: Bool
    public var requireGoogleGeoMatch: Bool
    public var expectedGoogleCountries: [String]
    public var failClosed: Bool

    public static let empty = EgressPinPolicyDTO(
        exactIps: [],
        allowedCidrs: [],
        allowedAsns: [],
        allowedCountries: [],
        blockedCountries: [],
        allowedCities: [],
        forbidDatacenter: false,
        requireDnsCountryMatch: false,
        requireGoogleGeoMatch: false,
        expectedGoogleCountries: [],
        failClosed: true
    )

    enum CodingKeys: String, CodingKey {
        case exactIps = "exact_ips"
        case allowedCidrs = "allowed_cidrs"
        case allowedAsns = "allowed_asns"
        case allowedCountries = "allowed_countries"
        case blockedCountries = "blocked_countries"
        case allowedCities = "allowed_cities"
        case forbidDatacenter = "forbid_datacenter"
        case requireDnsCountryMatch = "require_dns_country_match"
        case requireGoogleGeoMatch = "require_google_geo_match"
        case expectedGoogleCountries = "expected_google_countries"
        case failClosed = "fail_closed"
    }

    public init(
        exactIps: [String] = [],
        allowedCidrs: [String] = [],
        allowedAsns: [String] = [],
        allowedCountries: [String] = [],
        blockedCountries: [String] = [],
        allowedCities: [String] = [],
        forbidDatacenter: Bool = false,
        requireDnsCountryMatch: Bool = false,
        requireGoogleGeoMatch: Bool = false,
        expectedGoogleCountries: [String] = [],
        failClosed: Bool = true
    ) {
        self.exactIps = exactIps
        self.allowedCidrs = allowedCidrs
        self.allowedAsns = allowedAsns
        self.allowedCountries = allowedCountries
        self.blockedCountries = blockedCountries
        self.allowedCities = allowedCities
        self.forbidDatacenter = forbidDatacenter
        self.requireDnsCountryMatch = requireDnsCountryMatch
        self.requireGoogleGeoMatch = requireGoogleGeoMatch
        self.expectedGoogleCountries = expectedGoogleCountries
        self.failClosed = failClosed
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        exactIps = try c.decodeIfPresent([String].self, forKey: .exactIps) ?? []
        allowedCidrs = try c.decodeIfPresent([String].self, forKey: .allowedCidrs) ?? []
        allowedAsns = try c.decodeIfPresent([String].self, forKey: .allowedAsns) ?? []
        allowedCountries = try c.decodeIfPresent([String].self, forKey: .allowedCountries) ?? []
        blockedCountries = try c.decodeIfPresent([String].self, forKey: .blockedCountries) ?? []
        allowedCities = try c.decodeIfPresent([String].self, forKey: .allowedCities) ?? []
        forbidDatacenter = try c.decodeIfPresent(Bool.self, forKey: .forbidDatacenter) ?? false
        requireDnsCountryMatch = try c.decodeIfPresent(Bool.self, forKey: .requireDnsCountryMatch) ?? false
        requireGoogleGeoMatch = try c.decodeIfPresent(Bool.self, forKey: .requireGoogleGeoMatch) ?? false
        expectedGoogleCountries = try c.decodeIfPresent([String].self, forKey: .expectedGoogleCountries) ?? []
        failClosed = try c.decodeIfPresent(Bool.self, forKey: .failClosed) ?? true
    }
}

public struct EgressObservationDTO: Codable, Equatable, Sendable {
    public var ip: String?
    public var country: String?
    public var city: String?
    public var asn: String?
    public var isDatacenter: Bool?
    public var dnsResolverCountries: [String]
    public var googleObservedCountry: String?
    public var googleDomainRedirect: String?
    public var observedAtUnixMs: UInt64
    public var source: String

    enum CodingKeys: String, CodingKey {
        case ip, country, city, asn
        case isDatacenter = "is_datacenter"
        case dnsResolverCountries = "dns_resolver_countries"
        case googleObservedCountry = "google_observed_country"
        case googleDomainRedirect = "google_domain_redirect"
        case observedAtUnixMs = "observed_at_unix_ms"
        case source
    }

    public init(
        ip: String? = nil,
        country: String? = nil,
        city: String? = nil,
        asn: String? = nil,
        isDatacenter: Bool? = nil,
        dnsResolverCountries: [String] = [],
        googleObservedCountry: String? = nil,
        googleDomainRedirect: String? = nil,
        observedAtUnixMs: UInt64 = 0,
        source: String = ""
    ) {
        self.ip = ip
        self.country = country
        self.city = city
        self.asn = asn
        self.isDatacenter = isDatacenter
        self.dnsResolverCountries = dnsResolverCountries
        self.googleObservedCountry = googleObservedCountry
        self.googleDomainRedirect = googleDomainRedirect
        self.observedAtUnixMs = observedAtUnixMs
        self.source = source
    }
}

public struct EgressViolationDTO: Codable, Equatable, Identifiable, Sendable {
    public let code: String
    public let field: String
    public let expected: String?
    public let observed: String?
    public let message: String

    public var id: String { "\(code):\(field):\(observed ?? "")" }
}

public struct EgressVerdictDTO: Codable, Equatable, Sendable {
    public let verdict: String
    public let violations: [EgressViolationDTO]?

    public var isAllowed: Bool { verdict == "allowed" }
}

public struct EgressPinGetResultDTO: Codable, Equatable, Sendable {
    public let slotId: String?
    public let configured: Bool
    public let policy: EgressPinPolicyDTO

    enum CodingKeys: String, CodingKey {
        case slotId = "slot_id"
        case configured
        case policy
    }
}

public struct EgressPinSetResultDTO: Codable, Equatable, Sendable {
    public let slotId: String?
    public let policy: EgressPinPolicyDTO

    enum CodingKeys: String, CodingKey {
        case slotId = "slot_id"
        case policy
    }
}

public struct EgressEvaluateResultDTO: Codable, Equatable, Sendable {
    public let slotId: String?
    public let allowed: Bool
    public let verdict: EgressVerdictDTO
    public let violations: [EgressViolationDTO]

    enum CodingKeys: String, CodingKey {
        case slotId = "slot_id"
        case allowed
        case verdict
        case violations
    }
}

public struct OsIsolationCapabilitiesDTO: Codable, Equatable, Sendable {
    public let os: String
    public let backendName: String
    public let kernelEgressLockdown: Bool
    public let processAttribution: Bool
    public let binaryExecutionControl: Bool
    public let multiSlotGroupIsolation: Bool
    public let rootRequired: Bool
    public let notes: String
    public let implemented: Bool

    enum CodingKeys: String, CodingKey {
        case os
        case backendName = "backend_name"
        case kernelEgressLockdown = "kernel_egress_lockdown"
        case processAttribution = "process_attribution"
        case binaryExecutionControl = "binary_execution_control"
        case multiSlotGroupIsolation = "multi_slot_group_isolation"
        case rootRequired = "root_required"
        case notes
        case implemented
    }
}

public struct SlotConfigDTO: Codable, Equatable, Sendable {
    public var slotId: String
    public var name: String
    public var tier: SlotTierKind
    public var listenPort: UInt16
    public var nodeOrChainId: String?
    public var policyPackId: String
    public var egressPin: EgressPinPolicyDTO?
    public var antiLocationLevel: AntiLocationLevelKind
    public var requireProxyAuth: Bool
    public var allowBrowserProfileHint: String?
    public var protectedGid: UInt32?

    enum CodingKeys: String, CodingKey {
        case slotId = "slot_id"
        case name
        case tier
        case listenPort = "listen_port"
        case nodeOrChainId = "node_or_chain_id"
        case policyPackId = "policy_pack_id"
        case egressPin = "egress_pin"
        case antiLocationLevel = "anti_location_level"
        case requireProxyAuth = "require_proxy_auth"
        case allowBrowserProfileHint = "allow_browser_profile_hint"
        case protectedGid = "protected_gid"
    }

    public init(
        slotId: String,
        name: String,
        tier: SlotTierKind = .standard,
        listenPort: UInt16 = 0,
        nodeOrChainId: String? = nil,
        policyPackId: String = "privacy_audit",
        egressPin: EgressPinPolicyDTO? = nil,
        antiLocationLevel: AntiLocationLevelKind = .standard,
        requireProxyAuth: Bool = true,
        allowBrowserProfileHint: String? = nil,
        protectedGid: UInt32? = nil
    ) {
        self.slotId = slotId
        self.name = name
        self.tier = tier
        self.listenPort = listenPort
        self.nodeOrChainId = nodeOrChainId
        self.policyPackId = policyPackId
        self.egressPin = egressPin
        self.antiLocationLevel = antiLocationLevel
        self.requireProxyAuth = requireProxyAuth
        self.allowBrowserProfileHint = allowBrowserProfileHint
        self.protectedGid = protectedGid
    }
}

/// Zero-secret slot summary returned by `slots.*` RPCs (never contains passwords).
public struct SlotSummaryDTO: Codable, Equatable, Identifiable, Sendable {
    public let slotId: String
    public let name: String
    public let tier: SlotTierKind
    public let status: SlotStatusKind
    public let configuredPort: UInt16
    public let boundAddr: String?
    public let nodeOrChainId: String?
    public let policyPackId: String
    public let egressPin: EgressPinPolicyDTO?
    public let antiLocationLevel: AntiLocationLevelKind
    public let requireProxyAuth: Bool
    public let authUsername: String?
    public let passwordConfigured: Bool
    public let passwordFingerprintSha256: String?
    public let allowBrowserProfileHint: String?
    public let protectedGid: UInt32?
    public let revocationEpoch: UInt64
    public let activeFlows: Int
    public let bytesUp: UInt64
    public let bytesDown: UInt64
    public let lastError: String?

    public var id: String { slotId }

    public var effectivePortLabel: String {
        if let addr = boundAddr, !addr.isEmpty { return addr }
        return configuredPort > 0 ? "127.0.0.1:\(configuredPort)" : "127.0.0.1:自动"
    }

    enum CodingKeys: String, CodingKey {
        case slotId = "slot_id"
        case name
        case tier
        case status
        case configuredPort = "configured_port"
        case boundAddr = "bound_addr"
        case nodeOrChainId = "node_or_chain_id"
        case policyPackId = "policy_pack_id"
        case egressPin = "egress_pin"
        case antiLocationLevel = "anti_location_level"
        case requireProxyAuth = "require_proxy_auth"
        case authUsername = "auth_username"
        case passwordConfigured = "password_configured"
        case passwordFingerprintSha256 = "password_fingerprint_sha256"
        case allowBrowserProfileHint = "allow_browser_profile_hint"
        case protectedGid = "protected_gid"
        case revocationEpoch = "revocation_epoch"
        case activeFlows = "active_flows"
        case bytesUp = "bytes_up"
        case bytesDown = "bytes_down"
        case lastError = "last_error"
    }
}

public struct SlotsListResultDTO: Codable, Equatable, Sendable {
    public let slots: [SlotSummaryDTO]
    public let maxSlots: Int
    public let isolationMode: String
    public let isolationCapabilities: OsIsolationCapabilitiesDTO

    enum CodingKeys: String, CodingKey {
        case slots
        case maxSlots = "max_slots"
        case isolationMode = "isolation_mode"
        case isolationCapabilities = "isolation_capabilities"
    }
}

public struct SlotSingleResultDTO: Codable, Equatable, Sendable {
    public let slot: SlotSummaryDTO
}

public struct SlotsDeleteResultDTO: Codable, Equatable, Sendable {
    public let slotId: String
    public let deleted: Bool

    enum CodingKeys: String, CodingKey {
        case slotId = "slot_id"
        case deleted
    }
}

public struct BrowserProfileHintDTO: Codable, Equatable, Identifiable, Sendable {
    public let browser: String
    public let displayName: String
    public let proxyProtocol: String
    public let setupSteps: [String]
    public let recommendedSettings: [String]

    public var id: String { browser }

    enum CodingKeys: String, CodingKey {
        case browser
        case displayName = "display_name"
        case proxyProtocol = "proxy_protocol"
        case setupSteps = "setup_steps"
        case recommendedSettings = "recommended_settings"
    }
}

/// Strictly redacted browser integration bundle (never contains credentials).
public struct BrowserIntegrationBundleDTO: Codable, Equatable, Sendable {
    public let slotId: String
    public let slotName: String
    public let tier: SlotTierKind
    public let listenHost: String
    public let listenPort: UInt16
    public let httpProxyUri: String
    public let socks5ProxyUri: String
    public let requireProxyAuth: Bool
    public let authUsername: String?
    public let passwordConfigured: Bool
    public let passwordFingerprintSha256: String?
    public let chromiumPolicyJson: JSONValue
    public let chromiumLaunchArgs: [String]
    public let browserHints: [BrowserProfileHintDTO]
    public let isolationMode: String
    public let isolationBoundaryNote: String

    enum CodingKeys: String, CodingKey {
        case slotId = "slot_id"
        case slotName = "slot_name"
        case tier
        case listenHost = "listen_host"
        case listenPort = "listen_port"
        case httpProxyUri = "http_proxy_uri"
        case socks5ProxyUri = "socks5_proxy_uri"
        case requireProxyAuth = "require_proxy_auth"
        case authUsername = "auth_username"
        case passwordConfigured = "password_configured"
        case passwordFingerprintSha256 = "password_fingerprint_sha256"
        case chromiumPolicyJson = "chromium_policy_json"
        case chromiumLaunchArgs = "chromium_launch_args"
        case browserHints = "browser_hints"
        case isolationMode = "isolation_mode"
        case isolationBoundaryNote = "isolation_boundary_note"
    }
}

public struct SlotsBrowserPolicyResultDTO: Codable, Equatable, Sendable {
    public let bundle: BrowserIntegrationBundleDTO
}

/// Zero-secret summary of one configured outbound node or multi-hop chain.
public struct CoreNodeSummaryDTO: Codable, Equatable, Identifiable, Sendable {
    public let name: String
    public let `protocol`: String
    public let serverHint: String
    public let hostKind: String
    public let tls: Bool
    public let hopCount: Int
    public let hopKinds: [String]
    public let expectedExitCountry: String?
    public let hasAuth: Bool

    public var id: String { name }

    enum CodingKeys: String, CodingKey {
        case name
        case `protocol` = "protocol"
        case serverHint = "server_hint"
        case hostKind = "host_kind"
        case tls
        case hopCount = "hop_count"
        case hopKinds = "hop_kinds"
        case expectedExitCountry = "expected_exit_country"
        case hasAuth = "has_auth"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = try c.decode(String.self, forKey: .name)
        `protocol` = try c.decode(String.self, forKey: .protocol)
        serverHint = try c.decode(String.self, forKey: .serverHint)
        hostKind = try c.decode(String.self, forKey: .hostKind)
        tls = try c.decodeIfPresent(Bool.self, forKey: .tls) ?? false
        hopCount = try c.decodeIfPresent(Int.self, forKey: .hopCount) ?? 1
        hopKinds = try c.decodeIfPresent([String].self, forKey: .hopKinds) ?? []
        expectedExitCountry = try c.decodeIfPresent(String.self, forKey: .expectedExitCountry)
        hasAuth = try c.decodeIfPresent(Bool.self, forKey: .hasAuth) ?? false
    }
}

public struct ChainListResultDTO: Codable, Equatable, Sendable {
    public let configured: Bool
    public let activeNode: String?
    public let failoverEnabled: Bool
    public let digestV2: String?
    public let nodes: [CoreNodeSummaryDTO]

    enum CodingKeys: String, CodingKey {
        case configured
        case activeNode = "active_node"
        case failoverEnabled = "failover_enabled"
        case digestV2 = "digest_v2"
        case nodes
    }
}

public struct ChainImportResultDTO: Codable, Equatable, Sendable {
    public let digestV2: String
    public let nodeCount: Int
    public let activeNode: String?
    public let nodes: [CoreNodeSummaryDTO]

    enum CodingKeys: String, CodingKey {
        case digestV2 = "digest_v2"
        case nodeCount = "node_count"
        case activeNode = "active_node"
        case nodes
    }
}

public struct MihomoSkippedNodeDTO: Codable, Equatable, Identifiable, Sendable {
    public let name: String
    public let kind: String
    public let reason: String

    public var id: String { "\(name)|\(kind)|\(reason)" }

    public init(name: String, kind: String, reason: String) {
        self.name = name
        self.kind = kind
        self.reason = reason
    }
}

public struct ChainImportMihomoResultDTO: Codable, Equatable, Sendable {
    public let digestV2: String
    public let nodeCount: Int
    public let chainCount: Int
    public let skippedCount: Int
    public let activeNode: String?
    public let nodes: [CoreNodeSummaryDTO]
    public let skipped: [MihomoSkippedNodeDTO]

    enum CodingKeys: String, CodingKey {
        case digestV2 = "digest_v2"
        case nodeCount = "node_count"
        case chainCount = "chain_count"
        case skippedCount = "skipped_count"
        case activeNode = "active_node"
        case nodes
        case skipped
    }
}

public struct ChainDeleteResultDTO: Codable, Equatable, Sendable {
    public let deleted: Bool
    public let name: String?
    public let remainingNodes: Int
    public let activeNode: String?
    public let digestV2: String?

    enum CodingKeys: String, CodingKey {
        case deleted
        case name
        case remainingNodes = "remaining_nodes"
        case activeNode = "active_node"
        case digestV2 = "digest_v2"
    }
}

public struct ChainProbeResultDTO: Codable, Equatable, Sendable {
    public let name: String
    public let `protocol`: String?
    public let ok: Bool
    public let rttMs: UInt64?
    public let egressIp: String?
    public let egressCountry: String?
    public let error: String?

    enum CodingKeys: String, CodingKey {
        case name
        case `protocol` = "protocol"
        case ok
        case rttMs = "rtt_ms"
        case egressIp = "egress_ip"
        case egressCountry = "egress_country"
        case error
    }
}

public struct HygieneConfigDTO: Codable, Equatable, Sendable {
    public let defaultCooldownDays: UInt32
    public let recoveryCleanThreshold: UInt32
    public let strictUnverifiedOnHighRisk: Bool

    enum CodingKeys: String, CodingKey {
        case defaultCooldownDays = "default_cooldown_days"
        case recoveryCleanThreshold = "recovery_clean_threshold"
        case strictUnverifiedOnHighRisk = "strict_unverified_on_high_risk"
    }
}

public struct HygieneObservationDTO: Codable, Equatable, Sendable {
    public var ip: String?
    public var country: String?
    public var city: String?
    public var asn: String?
    public var isDatacenter: Bool?
    public var dnsResolverCountries: [String]
    public var googleObservedCountry: String?
    public var googleDomainRedirect: String?
    public var cloudflareCountry: String?
    public var ipinfoCountry: String?
    public var mullvadCountry: String?
    public var observedAtUnixMs: UInt64
    public var source: String

    enum CodingKeys: String, CodingKey {
        case ip, country, city, asn
        case isDatacenter = "is_datacenter"
        case dnsResolverCountries = "dns_resolver_countries"
        case googleObservedCountry = "google_observed_country"
        case googleDomainRedirect = "google_domain_redirect"
        case cloudflareCountry = "cloudflare_country"
        case ipinfoCountry = "ipinfo_country"
        case mullvadCountry = "mullvad_country"
        case observedAtUnixMs = "observed_at_unix_ms"
        case source
    }

    public init(
        ip: String? = nil,
        country: String? = nil,
        city: String? = nil,
        asn: String? = nil,
        isDatacenter: Bool? = nil,
        dnsResolverCountries: [String] = [],
        googleObservedCountry: String? = nil,
        googleDomainRedirect: String? = nil,
        cloudflareCountry: String? = nil,
        ipinfoCountry: String? = nil,
        mullvadCountry: String? = nil,
        observedAtUnixMs: UInt64 = 0,
        source: String = ""
    ) {
        self.ip = ip
        self.country = country
        self.city = city
        self.asn = asn
        self.isDatacenter = isDatacenter
        self.dnsResolverCountries = dnsResolverCountries
        self.googleObservedCountry = googleObservedCountry
        self.googleDomainRedirect = googleDomainRedirect
        self.cloudflareCountry = cloudflareCountry
        self.ipinfoCountry = ipinfoCountry
        self.mullvadCountry = mullvadCountry
        self.observedAtUnixMs = observedAtUnixMs
        self.source = source
    }
}

public struct DriftEventDTO: Codable, Equatable, Sendable {
    public let observedAtUnixMs: UInt64
    public let expectedCountry: String?
    public let observedCountry: String?
    public let googleObservedCountry: String?
    public let googleDomainRedirect: String?
    public let reason: String

    enum CodingKeys: String, CodingKey {
        case observedAtUnixMs = "observed_at_unix_ms"
        case expectedCountry = "expected_country"
        case observedCountry = "observed_country"
        case googleObservedCountry = "google_observed_country"
        case googleDomainRedirect = "google_domain_redirect"
        case reason
    }
}

public struct CorrectionSubmissionDTO: Codable, Equatable, Sendable {
    public let provider: String
    public let referenceNote: String
    public let submittedAtUnixMs: UInt64

    enum CodingKeys: String, CodingKey {
        case provider
        case referenceNote = "reference_note"
        case submittedAtUnixMs = "submitted_at_unix_ms"
    }
}

public struct IpHygieneRecordDTO: Codable, Equatable, Identifiable, Sendable {
    public let ip: String
    public let state: IpHealthStateKind
    public let expectedCountry: String?
    public let lastObservedCountry: String?
    public let lastGoogleCountry: String?
    public let lastGoogleDomain: String?
    public let quarantineReason: String?
    public let quarantinedAtUnixMs: UInt64?
    public let cooldownUntilUnixMs: UInt64?
    public let consecutiveCleanChecks: UInt32
    public let driftCount: UInt64
    public let lastCheckedAtUnixMs: UInt64?
    public let updatedAtUnixMs: UInt64
    public let driftHistory: [DriftEventDTO]
    public let correctionSubmissions: [CorrectionSubmissionDTO]

    public var id: String { ip }

    enum CodingKeys: String, CodingKey {
        case ip
        case state
        case expectedCountry = "expected_country"
        case lastObservedCountry = "last_observed_country"
        case lastGoogleCountry = "last_google_country"
        case lastGoogleDomain = "last_google_domain"
        case quarantineReason = "quarantine_reason"
        case quarantinedAtUnixMs = "quarantined_at_unix_ms"
        case cooldownUntilUnixMs = "cooldown_until_unix_ms"
        case consecutiveCleanChecks = "consecutive_clean_checks"
        case driftCount = "drift_count"
        case lastCheckedAtUnixMs = "last_checked_at_unix_ms"
        case updatedAtUnixMs = "updated_at_unix_ms"
        case driftHistory = "drift_history"
        case correctionSubmissions = "correction_submissions"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        ip = try c.decode(String.self, forKey: .ip)
        state = try c.decode(IpHealthStateKind.self, forKey: .state)
        expectedCountry = try c.decodeIfPresent(String.self, forKey: .expectedCountry)
        lastObservedCountry = try c.decodeIfPresent(String.self, forKey: .lastObservedCountry)
        lastGoogleCountry = try c.decodeIfPresent(String.self, forKey: .lastGoogleCountry)
        lastGoogleDomain = try c.decodeIfPresent(String.self, forKey: .lastGoogleDomain)
        quarantineReason = try c.decodeIfPresent(String.self, forKey: .quarantineReason)
        quarantinedAtUnixMs = try c.decodeIfPresent(UInt64.self, forKey: .quarantinedAtUnixMs)
        cooldownUntilUnixMs = try c.decodeIfPresent(UInt64.self, forKey: .cooldownUntilUnixMs)
        consecutiveCleanChecks = try c.decodeIfPresent(UInt32.self, forKey: .consecutiveCleanChecks) ?? 0
        driftCount = try c.decodeIfPresent(UInt64.self, forKey: .driftCount) ?? 0
        lastCheckedAtUnixMs = try c.decodeIfPresent(UInt64.self, forKey: .lastCheckedAtUnixMs)
        updatedAtUnixMs = try c.decodeIfPresent(UInt64.self, forKey: .updatedAtUnixMs) ?? 0
        driftHistory = try c.decodeIfPresent([DriftEventDTO].self, forKey: .driftHistory) ?? []
        correctionSubmissions = try c.decodeIfPresent([CorrectionSubmissionDTO].self, forKey: .correctionSubmissions) ?? []
    }
}

public struct IpHygieneListResultDTO: Codable, Equatable, Sendable {
    public let config: HygieneConfigDTO
    public let records: [IpHygieneRecordDTO]
    public let honestDisclaimer: String

    enum CodingKeys: String, CodingKey {
        case config
        case records
        case honestDisclaimer = "honest_disclaimer"
    }
}

public struct IpHygieneProbeGeoDriftResultDTO: Codable, Equatable, Sendable {
    public let ok: Bool
    public let available: Bool
    public let status: String
    public let driftDetected: Bool?
    public let error: String?
    public let report: JSONValue?
    public let record: IpHygieneRecordDTO?

    enum CodingKeys: String, CodingKey {
        case ok, available, status
        case driftDetected = "drift_detected"
        case error, report, record
    }
}

public struct IpHygieneRecordResultDTO: Codable, Equatable, Sendable {
    public let record: IpHygieneRecordDTO
}

public struct GeoCorrectionProviderLinkDTO: Codable, Equatable, Identifiable, Sendable {
    public let provider: String
    public let url: String
    public let purpose: String

    public var id: String { url }
}

public struct GeoSourceComparisonDTO: Codable, Equatable, Identifiable, Sendable {
    public let source: String
    public let observedCountry: String?
    public let observedDetail: String?
    public let matchesExpected: Bool?

    public var id: String { source }

    enum CodingKeys: String, CodingKey {
        case source
        case observedCountry = "observed_country"
        case observedDetail = "observed_detail"
        case matchesExpected = "matches_expected"
    }
}

public struct GeoCorrectionDossierDTO: Codable, Equatable, Sendable {
    public let ip: String
    public let expectedCountry: String
    public let expectedCity: String?
    public let generatedAtUnixMs: UInt64
    public let discrepancyDetected: Bool
    public let comparisons: [GeoSourceComparisonDTO]
    public let officialLinks: [GeoCorrectionProviderLinkDTO]
    public let rfc8805GeofeedExample: String
    public let copyReadyReport: String
    public let honestDisclaimer: String

    enum CodingKeys: String, CodingKey {
        case ip
        case expectedCountry = "expected_country"
        case expectedCity = "expected_city"
        case generatedAtUnixMs = "generated_at_unix_ms"
        case discrepancyDetected = "discrepancy_detected"
        case comparisons
        case officialLinks = "official_links"
        case rfc8805GeofeedExample = "rfc8805_geofeed_example"
        case copyReadyReport = "copy_ready_report"
        case honestDisclaimer = "honest_disclaimer"
    }
}

public struct IpHygieneCorrectionDossierResultDTO: Codable, Equatable, Sendable {
    public let dossier: GeoCorrectionDossierDTO
}

public struct AntiLocationStatusDTO: Codable, Equatable, Sendable {
    public let level: AntiLocationLevelKind
    public let blockedTotal: UInt64
    public let blockedByCategory: [String: UInt64]
    public let ruleCountStandard: Int
    public let ruleCountParanoid: Int
    public let stunTurnPorts: [UInt16]
    public let mobileGmsSharedDomainDisclosure: String
    public let zeroMitmVerified: Bool

    enum CodingKeys: String, CodingKey {
        case level
        case blockedTotal = "blocked_total"
        case blockedByCategory = "blocked_by_category"
        case ruleCountStandard = "rule_count_standard"
        case ruleCountParanoid = "rule_count_paranoid"
        case stunTurnPorts = "stun_turn_ports"
        case mobileGmsSharedDomainDisclosure = "mobile_gms_shared_domain_disclosure"
        case zeroMitmVerified = "zero_mitm_verified"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        level = try c.decodeIfPresent(AntiLocationLevelKind.self, forKey: .level) ?? .standard
        blockedTotal = try c.decodeIfPresent(UInt64.self, forKey: .blockedTotal) ?? 0
        blockedByCategory = try c.decodeIfPresent([String: UInt64].self, forKey: .blockedByCategory) ?? [:]
        ruleCountStandard = try c.decodeIfPresent(Int.self, forKey: .ruleCountStandard) ?? 0
        ruleCountParanoid = try c.decodeIfPresent(Int.self, forKey: .ruleCountParanoid) ?? 0
        stunTurnPorts = try c.decodeIfPresent([UInt16].self, forKey: .stunTurnPorts) ?? []
        mobileGmsSharedDomainDisclosure = try c.decodeIfPresent(String.self, forKey: .mobileGmsSharedDomainDisclosure) ?? ""
        zeroMitmVerified = try c.decodeIfPresent(Bool.self, forKey: .zeroMitmVerified) ?? true
    }
}

public struct ShieldStatusResultDTO: Codable, Equatable, Sendable {
    public let slotId: String?
    public let status: AntiLocationStatusDTO
    public let chromiumPolicy: JSONValue
    public let chromiumLaunchFlags: [String]

    enum CodingKeys: String, CodingKey {
        case slotId = "slot_id"
        case status
        case chromiumPolicy = "chromium_policy"
        case chromiumLaunchFlags = "chromium_launch_flags"
    }
}

public struct ShieldSetLevelResultDTO: Codable, Equatable, Sendable {
    public let slotId: String?
    public let level: AntiLocationLevelKind
    public let status: AntiLocationStatusDTO

    enum CodingKeys: String, CodingKey {
        case slotId = "slot_id"
        case level
        case status
    }
}

public struct PolicyPackRuleDTO: Codable, Equatable, Identifiable, Sendable {
    public let id: String
    public let pattern: String
    public let action: String
    public let appScope: String?
    public let builtin: Bool
    public let note: String?

    enum CodingKeys: String, CodingKey {
        case id, pattern, action
        case appScope = "app_scope"
        case builtin, note
    }
}

public struct PolicyPackIpPinDefaultsDTO: Codable, Equatable, Sendable {
    public let requireExactIp: Bool
    public let forbidDatacenter: Bool
    public let requireDnsCountryMatch: Bool
    public let requireGoogleGeoMatch: Bool
    public let failClosed: Bool
    public let recommendedCooldownDays: UInt32

    enum CodingKeys: String, CodingKey {
        case requireExactIp = "require_exact_ip"
        case forbidDatacenter = "forbid_datacenter"
        case requireDnsCountryMatch = "require_dns_country_match"
        case requireGoogleGeoMatch = "require_google_geo_match"
        case failClosed = "fail_closed"
        case recommendedCooldownDays = "recommended_cooldown_days"
    }
}

public struct PolicyPackDefaultsDTO: Codable, Equatable, Sendable {
    public let trafficMode: String
    public let requireSniMatch: Bool
    public let strictProtectedInbound: Bool
    public let antiLocationLevel: AntiLocationLevelKind
    public let recommendedSlotTier: String
    public let ipPin: PolicyPackIpPinDefaultsDTO

    enum CodingKeys: String, CodingKey {
        case trafficMode = "traffic_mode"
        case requireSniMatch = "require_sni_match"
        case strictProtectedInbound = "strict_protected_inbound"
        case antiLocationLevel = "anti_location_level"
        case recommendedSlotTier = "recommended_slot_tier"
        case ipPin = "ip_pin"
    }
}

public struct PolicyPackDescriptorDTO: Codable, Equatable, Identifiable, Sendable {
    public let id: String
    public let displayName: String
    public let description: String
    public let category: String
    public let builtin: Bool
    public let defaults: PolicyPackDefaultsDTO
    public let rules: [PolicyPackRuleDTO]

    enum CodingKeys: String, CodingKey {
        case id
        case displayName = "display_name"
        case description, category, builtin, defaults, rules
    }
}

public struct PolicyPacksListResultDTO: Codable, Equatable, Sendable {
    public let packs: [PolicyPackDescriptorDTO]
}

public struct PolicyPacksApplyResultDTO: Codable, Equatable, Sendable {
    public let packId: String
    public let slotId: String?
    public let policy: JSONValue
    public let pack: PolicyPackDescriptorDTO

    enum CodingKeys: String, CodingKey {
        case packId = "pack_id"
        case slotId = "slot_id"
        case policy, pack
    }
}

// MARK: - ControlSocketClient Console v2 RPC Extension

public extension ControlSocketClient {
    private static func jsonDict<T: Encodable>(_ value: T) throws -> [String: Any] {
        let data = try JSONEncoder().encode(value)
        guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw ControlSocketError.invalidPayload("failed to encode DTO as JSON object")
        }
        return obj
    }

    // Slots
    func slotsList() async throws -> SlotsListResultDTO {
        try await requestDecodable(SlotsListResultDTO.self, action: "slots.list")
    }

    func slotsCreate(config: SlotConfigDTO, egressIp: String? = nil) async throws -> SlotSingleResultDTO {
        var payload: [String: Any] = ["config": try Self.jsonDict(config)]
        if let egressIp, !egressIp.isEmpty { payload["egress_ip"] = egressIp }
        return try await requestDecodable(SlotSingleResultDTO.self, action: "slots.create", payload: payload)
    }

    func slotsUpdate(config: SlotConfigDTO, egressIp: String? = nil) async throws -> SlotSingleResultDTO {
        var payload: [String: Any] = ["config": try Self.jsonDict(config)]
        if let egressIp, !egressIp.isEmpty { payload["egress_ip"] = egressIp }
        return try await requestDecodable(SlotSingleResultDTO.self, action: "slots.update", payload: payload)
    }

    func slotsDelete(slotId: String) async throws -> SlotsDeleteResultDTO {
        try await requestDecodable(SlotsDeleteResultDTO.self, action: "slots.delete", payload: ["slot_id": slotId])
    }

    func slotsStart(slotId: String, egressIp: String? = nil) async throws -> SlotSingleResultDTO {
        var payload: [String: Any] = ["slot_id": slotId]
        if let egressIp, !egressIp.isEmpty { payload["egress_ip"] = egressIp }
        return try await requestDecodable(SlotSingleResultDTO.self, action: "slots.start", payload: payload)
    }

    func slotsStop(slotId: String, reason: String? = nil) async throws -> SlotSingleResultDTO {
        var payload: [String: Any] = ["slot_id": slotId]
        if let reason, !reason.isEmpty { payload["reason"] = reason }
        return try await requestDecodable(SlotSingleResultDTO.self, action: "slots.stop", payload: payload)
    }

    func slotsRevoke(slotId: String, reason: String? = nil) async throws -> SlotSingleResultDTO {
        var payload: [String: Any] = ["slot_id": slotId]
        if let reason, !reason.isEmpty { payload["reason"] = reason }
        return try await requestDecodable(SlotSingleResultDTO.self, action: "slots.revoke", payload: payload)
    }

    func slotsBrowserPolicy(slotId: String) async throws -> SlotsBrowserPolicyResultDTO {
        try await requestDecodable(SlotsBrowserPolicyResultDTO.self, action: "slots.browser_policy", payload: ["slot_id": slotId])
    }

    // Chains & Residential Nodes
    func chainList() async throws -> ChainListResultDTO {
        try await requestDecodable(ChainListResultDTO.self, action: "chain.list")
    }

    func chainImport(content: String, merge: Bool = true) async throws -> ChainImportResultDTO {
        try await requestDecodable(
            ChainImportResultDTO.self,
            action: "chain.import",
            payload: ["content": content, "merge": merge],
            timeout: 15.0
        )
    }

    func chainImportMihomoYaml(content: String, merge: Bool = true) async throws -> ChainImportMihomoResultDTO {
        try await requestDecodable(
            ChainImportMihomoResultDTO.self,
            action: "chain.import_mihomo_yaml",
            payload: ["content": content, "merge": merge],
            timeout: 15.0
        )
    }

    func chainDelete(name: String? = nil) async throws -> ChainDeleteResultDTO {
        var payload: [String: Any] = [:]
        if let name, !name.isEmpty { payload["name"] = name }
        return try await requestDecodable(ChainDeleteResultDTO.self, action: "chain.delete", payload: payload)
    }

    func chainProbe(name: String, timeoutMs: UInt64? = nil) async throws -> ChainProbeResultDTO {
        var payload: [String: Any] = ["name": name]
        if let timeoutMs { payload["timeout_ms"] = timeoutMs }
        return try await requestDecodable(ChainProbeResultDTO.self, action: "chain.probe", payload: payload, timeout: 20.0)
    }

    // Egress Pinning
    func egressPinGet(slotId: String? = nil) async throws -> EgressPinGetResultDTO {
        var payload: [String: Any] = [:]
        if let slotId, !slotId.isEmpty { payload["slot_id"] = slotId }
        return try await requestDecodable(EgressPinGetResultDTO.self, action: "egress.pin_get", payload: payload)
    }

    func egressPinSet(policy: EgressPinPolicyDTO, slotId: String? = nil) async throws -> EgressPinSetResultDTO {
        var payload: [String: Any] = ["policy": try Self.jsonDict(policy)]
        if let slotId, !slotId.isEmpty { payload["slot_id"] = slotId }
        return try await requestDecodable(EgressPinSetResultDTO.self, action: "egress.pin_set", payload: payload)
    }

    func egressEvaluate(
        observation: EgressObservationDTO,
        slotId: String? = nil,
        policy: EgressPinPolicyDTO? = nil
    ) async throws -> EgressEvaluateResultDTO {
        var payload: [String: Any] = ["observation": try Self.jsonDict(observation)]
        if let slotId, !slotId.isEmpty { payload["slot_id"] = slotId }
        if let policy { payload["policy"] = try Self.jsonDict(policy) }
        return try await requestDecodable(EgressEvaluateResultDTO.self, action: "egress.evaluate", payload: payload)
    }

    // IP Hygiene & Geo-Recovery
    func ipHygieneList(ip: String? = nil) async throws -> IpHygieneListResultDTO {
        var payload: [String: Any] = [:]
        if let ip, !ip.isEmpty { payload["ip"] = ip }
        return try await requestDecodable(IpHygieneListResultDTO.self, action: "ip_hygiene.list", payload: payload)
    }

    func ipHygieneProbeGeoDrift(
        slotId: String? = nil,
        expectedCountry: String? = nil,
        proxyPort: UInt16? = nil,
        observation: HygieneObservationDTO? = nil
    ) async throws -> IpHygieneProbeGeoDriftResultDTO {
        var payload: [String: Any] = [:]
        if let slotId, !slotId.isEmpty { payload["slot_id"] = slotId }
        if let expectedCountry, !expectedCountry.isEmpty { payload["expected_country"] = expectedCountry }
        if let proxyPort, proxyPort > 0 { payload["proxy_port"] = proxyPort }
        if let observation { payload["observation"] = try Self.jsonDict(observation) }
        return try await requestDecodable(
            IpHygieneProbeGeoDriftResultDTO.self,
            action: "ip_hygiene.probe_geo_drift",
            payload: payload,
            timeout: 25.0
        )
    }

    func ipHygieneQuarantine(ip: String, reason: String, cooldownDays: UInt32? = nil) async throws -> IpHygieneRecordResultDTO {
        var payload: [String: Any] = ["ip": ip, "reason": reason]
        if let cooldownDays { payload["cooldown_days"] = cooldownDays }
        return try await requestDecodable(IpHygieneRecordResultDTO.self, action: "ip_hygiene.quarantine", payload: payload)
    }

    func ipHygieneReleaseQuarantine(ip: String) async throws -> IpHygieneRecordResultDTO {
        try await requestDecodable(IpHygieneRecordResultDTO.self, action: "ip_hygiene.release_quarantine", payload: ["ip": ip])
    }

    func ipHygieneCorrectionDossier(
        ip: String,
        expectedCountry: String,
        expectedCity: String? = nil,
        observation: HygieneObservationDTO? = nil
    ) async throws -> IpHygieneCorrectionDossierResultDTO {
        var payload: [String: Any] = ["ip": ip, "expected_country": expectedCountry]
        if let expectedCity, !expectedCity.isEmpty { payload["expected_city"] = expectedCity }
        if let observation { payload["observation"] = try Self.jsonDict(observation) }
        return try await requestDecodable(IpHygieneCorrectionDossierResultDTO.self, action: "ip_hygiene.correction_dossier", payload: payload)
    }

    func ipHygieneRecordSubmission(ip: String, provider: String, referenceNote: String) async throws -> IpHygieneRecordResultDTO {
        let payload: [String: Any] = [
            "ip": ip,
            "provider": provider,
            "reference_note": referenceNote,
        ]
        return try await requestDecodable(IpHygieneRecordResultDTO.self, action: "ip_hygiene.record_submission", payload: payload)
    }

    // Shield & Policy Packs
    func shieldStatus(slotId: String? = nil) async throws -> ShieldStatusResultDTO {
        var payload: [String: Any] = [:]
        if let slotId, !slotId.isEmpty { payload["slot_id"] = slotId }
        return try await requestDecodable(ShieldStatusResultDTO.self, action: "shield.status", payload: payload)
    }

    func shieldSetLevel(level: AntiLocationLevelKind, slotId: String? = nil) async throws -> ShieldSetLevelResultDTO {
        var payload: [String: Any] = ["level": level.rawValue]
        if let slotId, !slotId.isEmpty { payload["slot_id"] = slotId }
        return try await requestDecodable(ShieldSetLevelResultDTO.self, action: "shield.set_level", payload: payload)
    }

    func policyPacksList() async throws -> PolicyPacksListResultDTO {
        try await requestDecodable(PolicyPacksListResultDTO.self, action: "policy_packs.list")
    }

    func policyPacksApply(
        packId: String,
        slotId: String? = nil,
        customPack: PolicyPackDescriptorDTO? = nil
    ) async throws -> PolicyPacksApplyResultDTO {
        var payload: [String: Any] = ["pack_id": packId]
        if let slotId, !slotId.isEmpty { payload["slot_id"] = slotId }
        if let customPack { payload["custom_pack"] = try Self.jsonDict(customPack) }
        return try await requestDecodable(
            PolicyPacksApplyResultDTO.self,
            action: "policy_packs.apply",
            payload: payload,
            timeout: 15.0
        )
    }
}
