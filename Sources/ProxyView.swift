import SwiftUI
import AppKit
import UniformTypeIdentifiers

// MARK: - Canonical Zero-Credential Models (§10.1, §10.3)

/// Explicit proxy mode (`external_tun` is default; `builtin_app_only` is experimental opt-in).
enum ProxyModeKind: String, Codable, Equatable, CaseIterable, Identifiable, Sendable {
    case externalTun = "external_tun"
    case builtinAppOnly = "builtin_app_only"

    var id: String { rawValue }

    var title: String {
        switch self {
        case .externalTun: return "外部 Clash Verge · TUN（默认）"
        case .builtinAppOnly: return "内置 Airlock 安全内核 · 应用专用（纯 Rust）"
        }
    }

    var shortTitle: String {
        switch self {
        case .externalTun: return "外部 Clash Verge · TUN"
        case .builtinAppOnly: return "内置 Airlock 内核"
        }
    }

    var upstreamPort: Int {
        switch self {
        case .externalTun: return 7893
        case .builtinAppOnly: return 17893
        }
    }

    var isExperimental: Bool { self == .builtinAppOnly }
}

/// Two-tier explicit bootstrap DNS policy for built-in Mihomo (§6.3).
enum ProxyBootstrapPolicy: String, Codable, Equatable, Sendable {
    case ipOnlyZeroBootstrapDns = "ip_only_zero_bootstrap_dns"
    case explicitBootstrapDns = "explicit_bootstrap_dns"

    var title: String {
        switch self {
        case .ipOnlyZeroBootstrapDns:
            return "纯 IP 零引导 DNS（Tier 1 · 推荐）"
        case .explicitBootstrapDns:
            return "显式加密引导 DNS（Tier 2 · IP 字面量 DoH/DoT）"
        }
    }

    var summary: String {
        switch self {
        case .ipOnlyZeroBootstrapDns:
            return "全部节点均为公网 IP 字面量，引导解析器锁死 127.0.0.1:1，启动与运行期间零直连 DNS。"
        case .explicitBootstrapDns:
            return "存在域名型代理节点，仅通过用户显式确认的公网 IP DoH/DoT 解析节点域名；不可达时 fail-closed，绝不回落系统 DNS。"
        }
    }
}

/// Active proxy selection mode (`automatic` failover vs user `manual` fixed node).
enum ProxySelectionMode: String, Codable, Equatable, Sendable {
    case automatic = "automatic"
    case manual = "manual"
    case unknown = "unknown"

    var title: String {
        switch self {
        case .automatic: return "自动切换"
        case .manual: return "固定节点（手动）"
        case .unknown: return "待确认"
        }
    }
}

/// Five-state trusted automatic failover status (§10.1, §10.3).
enum ProxyFailoverTrustState: String, Codable, Equatable, CaseIterable, Sendable {
    case trusted = "trusted"
    case changedPendingReview = "changed_pending_review"
    case unenrolled = "unenrolled"
    case sharedReadOnly = "shared_read_only"
    case unavailable = "unavailable"

    var label: String {
        switch self {
        case .trusted: return "已信任"
        case .changedPendingReview: return "配置已变更 · 待复核"
        case .unenrolled: return "未登记"
        case .sharedReadOnly: return "仅观察（共享组）"
        case .unavailable: return "不可用"
        }
    }
}

/// Four real-time remaining lease countdowns in milliseconds (`status.proxy.leases`).
struct ProxyLeaseStatus: Codable, Equatable, Sendable {
    let tunRemainingMs: UInt64
    let vpnRemainingMs: UInt64
    let proxyRemainingMs: UInt64
    let auditRemainingMs: UInt64

    static let zero = ProxyLeaseStatus(
        tunRemainingMs: 0,
        vpnRemainingMs: 0,
        proxyRemainingMs: 0,
        auditRemainingMs: 0
    )

    enum CodingKeys: String, CodingKey {
        case tunRemainingMs = "tun_remaining_ms"
        case vpnRemainingMs = "vpn_remaining_ms"
        case proxyRemainingMs = "proxy_remaining_ms"
        case auditRemainingMs = "audit_remaining_ms"
    }

    init(
        tunRemainingMs: UInt64 = 0,
        vpnRemainingMs: UInt64 = 0,
        proxyRemainingMs: UInt64 = 0,
        auditRemainingMs: UInt64 = 0
    ) {
        self.tunRemainingMs = tunRemainingMs
        self.vpnRemainingMs = vpnRemainingMs
        self.proxyRemainingMs = proxyRemainingMs
        self.auditRemainingMs = auditRemainingMs
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        tunRemainingMs = try c.decodeIfPresent(UInt64.self, forKey: .tunRemainingMs) ?? 0
        vpnRemainingMs = try c.decodeIfPresent(UInt64.self, forKey: .vpnRemainingMs) ?? 0
        proxyRemainingMs = try c.decodeIfPresent(UInt64.self, forKey: .proxyRemainingMs) ?? 0
        auditRemainingMs = try c.decodeIfPresent(UInt64.self, forKey: .auditRemainingMs) ?? 0
    }

    var hasAnyActive: Bool {
        tunRemainingMs > 0 || vpnRemainingMs > 0 || proxyRemainingMs > 0 || auditRemainingMs > 0
    }

    func remainingMs(from base: UInt64, elapsedMs: UInt64) -> UInt64 {
        base > elapsedMs ? base - elapsedMs : 0
    }

    static func formatCountdown(_ ms: UInt64) -> String {
        guard ms > 0 else { return "已过期" }
        let seconds = Double(ms) / 1000.0
        if seconds < 10.0 {
            return String(format: "%.1f s", seconds)
        }
        return String(format: "%.0f s", seconds.rounded(.up))
    }
}

/// Zero-credential view of trusted automatic failover state (`status.proxy.failover`).
struct ProxyFailoverView: Codable, Equatable, Sendable {
    let state: ProxyFailoverTrustState
    let group: String?
    let fallbackGroup: String?
    let members: [String]
    let digestV2: String?
    let enrolledDigestV2: String?
    let testURL: String?
    let rechecking: Bool
    let lastRecheckTs: UInt64?
    let nextRecheckInMs: UInt64
    let note: String

    static let empty = ProxyFailoverView(
        state: .unavailable,
        group: nil,
        fallbackGroup: nil,
        members: [],
        digestV2: nil,
        enrolledDigestV2: nil,
        testURL: nil,
        rechecking: false,
        lastRecheckTs: nil,
        nextRecheckInMs: 0,
        note: ""
    )

    enum CodingKeys: String, CodingKey {
        case state
        case group
        case fallbackGroup = "fallback_group"
        case members
        case digestV2 = "digest_v2"
        case enrolledDigestV2 = "enrolled_digest_v2"
        case testURL = "test_url"
        case rechecking
        case lastRecheckTs = "last_recheck_ts"
        case nextRecheckInMs = "next_recheck_in_ms"
        case note
    }

    init(
        state: ProxyFailoverTrustState = .unavailable,
        group: String? = nil,
        fallbackGroup: String? = nil,
        members: [String] = [],
        digestV2: String? = nil,
        enrolledDigestV2: String? = nil,
        testURL: String? = nil,
        rechecking: Bool = false,
        lastRecheckTs: UInt64? = nil,
        nextRecheckInMs: UInt64 = 0,
        note: String = ""
    ) {
        self.state = state
        self.group = group
        self.fallbackGroup = fallbackGroup
        self.members = members
        self.digestV2 = digestV2
        self.enrolledDigestV2 = enrolledDigestV2
        self.testURL = testURL
        self.rechecking = rechecking
        self.lastRecheckTs = lastRecheckTs
        self.nextRecheckInMs = nextRecheckInMs
        self.note = note
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        state = try c.decodeIfPresent(ProxyFailoverTrustState.self, forKey: .state) ?? .unavailable
        group = try c.decodeIfPresent(String.self, forKey: .group)
        fallbackGroup = try c.decodeIfPresent(String.self, forKey: .fallbackGroup)
        members = try c.decodeIfPresent([String].self, forKey: .members) ?? []
        digestV2 = try c.decodeIfPresent(String.self, forKey: .digestV2)
        enrolledDigestV2 = try c.decodeIfPresent(String.self, forKey: .enrolledDigestV2)
        testURL = try c.decodeIfPresent(String.self, forKey: .testURL)
        rechecking = try c.decodeIfPresent(Bool.self, forKey: .rechecking) ?? false
        lastRecheckTs = try c.decodeIfPresent(UInt64.self, forKey: .lastRecheckTs)
        nextRecheckInMs = try c.decodeIfPresent(UInt64.self, forKey: .nextRecheckInMs) ?? 0
        note = try c.decodeIfPresent(String.self, forKey: .note) ?? ""
    }

    var canTrust: Bool {
        guard state == .unenrolled || state == .changedPendingReview else { return false }
        return ProxyDigestFormatter.isValidHex(digestV2)
    }

    var canRevoke: Bool {
        state == .trusted || (enrolledDigestV2 != nil && !(enrolledDigestV2?.isEmpty ?? true))
    }
}

/// Zero-credential metadata of a verified built-in local config snapshot.
struct ProxySnapshotMetadata: Codable, Equatable, Identifiable, Sendable {
    let snapshotId: String
    let digestV2: String
    let createdAt: UInt64
    let bootstrapPolicy: ProxyBootstrapPolicy
    let nodeCount: Int
    let entryGroup: String

    var id: String { snapshotId }

    enum CodingKeys: String, CodingKey {
        case snapshotId = "snapshot_id"
        case digestV2 = "digest_v2"
        case createdAt = "created_at"
        case bootstrapPolicy = "bootstrap_policy"
        case nodeCount = "node_count"
        case entryGroup = "entry_group"
    }
}

/// Zero-credential snapshot status embedded in `status.proxy.config`.
struct ProxyConfigSummary: Codable, Equatable, Sendable {
    let activeSnapshotId: String?
    let activeDigestV2: String?
    let activeCreatedAt: UInt64?
    let activeNodeCount: Int
    let activeEntryGroup: String?
    let activeBootstrapPolicy: ProxyBootstrapPolicy?
    let rollbackAvailable: Bool
    let previousSnapshotId: String?
    let previousDigestV2: String?
    let previousCreatedAt: UInt64?
    let previousNodeCount: Int
    let previousEntryGroup: String?
    let previousBootstrapPolicy: ProxyBootstrapPolicy?

    static let empty = ProxyConfigSummary(
        activeSnapshotId: nil,
        activeDigestV2: nil,
        activeCreatedAt: nil,
        activeNodeCount: 0,
        activeEntryGroup: nil,
        activeBootstrapPolicy: nil,
        rollbackAvailable: false,
        previousSnapshotId: nil,
        previousDigestV2: nil,
        previousCreatedAt: nil,
        previousNodeCount: 0,
        previousEntryGroup: nil,
        previousBootstrapPolicy: nil
    )

    enum CodingKeys: String, CodingKey {
        case activeSnapshotId = "active_snapshot_id"
        case activeDigestV2 = "active_digest_v2"
        case activeCreatedAt = "active_created_at"
        case activeNodeCount = "active_node_count"
        case activeEntryGroup = "active_entry_group"
        case activeBootstrapPolicy = "active_bootstrap_policy"
        case rollbackAvailable = "rollback_available"
        case previousSnapshotId = "previous_snapshot_id"
        case previousDigestV2 = "previous_digest_v2"
        case previousCreatedAt = "previous_created_at"
        case previousNodeCount = "previous_node_count"
        case previousEntryGroup = "previous_entry_group"
        case previousBootstrapPolicy = "previous_bootstrap_policy"
    }

    init(
        activeSnapshotId: String? = nil,
        activeDigestV2: String? = nil,
        activeCreatedAt: UInt64? = nil,
        activeNodeCount: Int = 0,
        activeEntryGroup: String? = nil,
        activeBootstrapPolicy: ProxyBootstrapPolicy? = nil,
        rollbackAvailable: Bool = false,
        previousSnapshotId: String? = nil,
        previousDigestV2: String? = nil,
        previousCreatedAt: UInt64? = nil,
        previousNodeCount: Int = 0,
        previousEntryGroup: String? = nil,
        previousBootstrapPolicy: ProxyBootstrapPolicy? = nil
    ) {
        self.activeSnapshotId = activeSnapshotId
        self.activeDigestV2 = activeDigestV2
        self.activeCreatedAt = activeCreatedAt
        self.activeNodeCount = activeNodeCount
        self.activeEntryGroup = activeEntryGroup
        self.activeBootstrapPolicy = activeBootstrapPolicy
        self.rollbackAvailable = rollbackAvailable
        self.previousSnapshotId = previousSnapshotId
        self.previousDigestV2 = previousDigestV2
        self.previousCreatedAt = previousCreatedAt
        self.previousNodeCount = previousNodeCount
        self.previousEntryGroup = previousEntryGroup
        self.previousBootstrapPolicy = previousBootstrapPolicy
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        activeSnapshotId = try c.decodeIfPresent(String.self, forKey: .activeSnapshotId)
        activeDigestV2 = try c.decodeIfPresent(String.self, forKey: .activeDigestV2)
        activeCreatedAt = try c.decodeIfPresent(UInt64.self, forKey: .activeCreatedAt)
        activeNodeCount = try c.decodeIfPresent(Int.self, forKey: .activeNodeCount) ?? 0
        activeEntryGroup = try c.decodeIfPresent(String.self, forKey: .activeEntryGroup)
        activeBootstrapPolicy = try c.decodeIfPresent(ProxyBootstrapPolicy.self, forKey: .activeBootstrapPolicy)
        rollbackAvailable = try c.decodeIfPresent(Bool.self, forKey: .rollbackAvailable) ?? false
        previousSnapshotId = try c.decodeIfPresent(String.self, forKey: .previousSnapshotId)
        previousDigestV2 = try c.decodeIfPresent(String.self, forKey: .previousDigestV2)
        previousCreatedAt = try c.decodeIfPresent(UInt64.self, forKey: .previousCreatedAt)
        previousNodeCount = try c.decodeIfPresent(Int.self, forKey: .previousNodeCount) ?? 0
        previousEntryGroup = try c.decodeIfPresent(String.self, forKey: .previousEntryGroup)
        previousBootstrapPolicy = try c.decodeIfPresent(ProxyBootstrapPolicy.self, forKey: .previousBootstrapPolicy)
    }

    var activeSnapshot: ProxySnapshotMetadata? {
        guard let id = activeSnapshotId, let digest = activeDigestV2 else { return nil }
        return ProxySnapshotMetadata(
            snapshotId: id,
            digestV2: digest,
            createdAt: activeCreatedAt ?? 0,
            bootstrapPolicy: activeBootstrapPolicy ?? .ipOnlyZeroBootstrapDns,
            nodeCount: activeNodeCount,
            entryGroup: activeEntryGroup ?? ""
        )
    }

    var previousSnapshot: ProxySnapshotMetadata? {
        guard let id = previousSnapshotId, let digest = previousDigestV2 else { return nil }
        return ProxySnapshotMetadata(
            snapshotId: id,
            digestV2: digest,
            createdAt: previousCreatedAt ?? 0,
            bootstrapPolicy: previousBootstrapPolicy ?? .ipOnlyZeroBootstrapDns,
            nodeCount: previousNodeCount,
            entryGroup: previousEntryGroup ?? ""
        )
    }
}

/// Lightweight 500ms `status.proxy` broadcast summary (§10.3). ZERO credential fields.
struct ProxyStatusSummary: Codable, Equatable, Sendable {
    static let noConfirmedBackupCopy = "当前节点可用，暂无可确认的备用节点"
    static let defaultBuiltinBoundaryNote =
        "内置模式仅作用于受保护应用（未启用系统 TUN），不拦截系统 mDNSResponder / trustd / ICMP 侧信道"
    static let defaultExternalBoundaryNote =
        "外部 Clash Verge TUN 接管系统路由（受局域网排除路由、IPv6 与 Verge 规则模式影响）"

    let mode: ProxyModeKind
    let modeExperimental: Bool
    let builtinAvailable: Bool
    let builtinConfigured: Bool
    let dnsCaptureVerified: Bool
    let dnsBoundaryNote: String
    let dnsBootstrapPolicy: ProxyBootstrapPolicy?
    let generation: UInt64
    let groupsRevision: UInt64
    let controllerOK: Bool
    let upstreamPort: Int
    let entryGroup: String?
    let activeLeaf: String?
    let activeProtocol: String?
    let selectionMode: ProxySelectionMode
    let backupSummary: String
    let backupHealthyCount: Int
    let backupTotalCount: Int
    let leases: ProxyLeaseStatus
    let blockReason: String?
    let pendingChecks: [String]
    let failover: ProxyFailoverView
    let config: ProxyConfigSummary

    static let `default` = ProxyStatusSummary(
        mode: .externalTun,
        modeExperimental: false,
        builtinAvailable: false,
        builtinConfigured: false,
        dnsCaptureVerified: false,
        dnsBoundaryNote: defaultExternalBoundaryNote,
        dnsBootstrapPolicy: nil,
        generation: 0,
        groupsRevision: 0,
        controllerOK: false,
        upstreamPort: 7893,
        entryGroup: nil,
        activeLeaf: nil,
        activeProtocol: nil,
        selectionMode: .unknown,
        backupSummary: "当前节点与备用节点均未确认可用",
        backupHealthyCount: 0,
        backupTotalCount: 0,
        leases: .zero,
        blockReason: "等待网关连接与保护核验",
        pendingChecks: [],
        failover: .empty,
        config: .empty
    )

    enum CodingKeys: String, CodingKey {
        case mode
        case modeExperimental = "mode_experimental"
        case builtinAvailable = "builtin_available"
        case builtinConfigured = "builtin_configured"
        case dnsCaptureVerified = "dns_capture_verified"
        case dnsBoundaryNote = "dns_boundary_note"
        case dnsBootstrapPolicy = "dns_bootstrap_policy"
        case generation
        case groupsRevision = "groups_revision"
        case controllerOK = "controller_ok"
        case upstreamPort = "upstream_port"
        case entryGroup = "entry_group"
        case activeLeaf = "active_leaf"
        case activeProtocol = "active_protocol"
        case selectionMode = "selection_mode"
        case backupSummary = "backup_summary"
        case backupHealthyCount = "backup_healthy_count"
        case backupTotalCount = "backup_total_count"
        case leases
        case blockReason = "block_reason"
        case pendingChecks = "pending_checks"
        case failover
        case config
    }

    init(
        mode: ProxyModeKind,
        modeExperimental: Bool,
        builtinAvailable: Bool,
        builtinConfigured: Bool,
        dnsCaptureVerified: Bool,
        dnsBoundaryNote: String,
        dnsBootstrapPolicy: ProxyBootstrapPolicy?,
        generation: UInt64,
        groupsRevision: UInt64,
        controllerOK: Bool,
        upstreamPort: Int,
        entryGroup: String?,
        activeLeaf: String?,
        activeProtocol: String?,
        selectionMode: ProxySelectionMode,
        backupSummary: String,
        backupHealthyCount: Int,
        backupTotalCount: Int,
        leases: ProxyLeaseStatus,
        blockReason: String?,
        pendingChecks: [String],
        failover: ProxyFailoverView,
        config: ProxyConfigSummary
    ) {
        self.mode = mode
        self.modeExperimental = modeExperimental
        self.builtinAvailable = builtinAvailable
        self.builtinConfigured = builtinConfigured
        self.dnsCaptureVerified = dnsCaptureVerified
        self.dnsBoundaryNote = dnsBoundaryNote
        self.dnsBootstrapPolicy = dnsBootstrapPolicy
        self.generation = generation
        self.groupsRevision = groupsRevision
        self.controllerOK = controllerOK
        self.upstreamPort = upstreamPort
        self.entryGroup = entryGroup
        self.activeLeaf = activeLeaf
        self.activeProtocol = activeProtocol
        self.selectionMode = selectionMode
        self.backupSummary = backupSummary
        self.backupHealthyCount = backupHealthyCount
        self.backupTotalCount = backupTotalCount
        self.leases = leases
        self.blockReason = blockReason
        self.pendingChecks = pendingChecks
        self.failover = failover
        self.config = config
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let decodedMode = try c.decodeIfPresent(ProxyModeKind.self, forKey: .mode) ?? .externalTun
        mode = decodedMode
        modeExperimental = try c.decodeIfPresent(Bool.self, forKey: .modeExperimental) ?? decodedMode.isExperimental
        builtinAvailable = try c.decodeIfPresent(Bool.self, forKey: .builtinAvailable) ?? false
        builtinConfigured = try c.decodeIfPresent(Bool.self, forKey: .builtinConfigured) ?? false
        dnsCaptureVerified = try c.decodeIfPresent(Bool.self, forKey: .dnsCaptureVerified) ?? false
        dnsBoundaryNote = try c.decodeIfPresent(String.self, forKey: .dnsBoundaryNote)
            ?? (decodedMode == .builtinAppOnly ? Self.defaultBuiltinBoundaryNote : Self.defaultExternalBoundaryNote)
        dnsBootstrapPolicy = try c.decodeIfPresent(ProxyBootstrapPolicy.self, forKey: .dnsBootstrapPolicy)
        generation = try c.decodeIfPresent(UInt64.self, forKey: .generation) ?? 0
        groupsRevision = try c.decodeIfPresent(UInt64.self, forKey: .groupsRevision) ?? 0
        controllerOK = try c.decodeIfPresent(Bool.self, forKey: .controllerOK) ?? false
        upstreamPort = try c.decodeIfPresent(Int.self, forKey: .upstreamPort) ?? decodedMode.upstreamPort
        entryGroup = try c.decodeIfPresent(String.self, forKey: .entryGroup)
        activeLeaf = try c.decodeIfPresent(String.self, forKey: .activeLeaf)
        activeProtocol = try c.decodeIfPresent(String.self, forKey: .activeProtocol)
        selectionMode = try c.decodeIfPresent(ProxySelectionMode.self, forKey: .selectionMode) ?? .unknown
        backupSummary = try c.decodeIfPresent(String.self, forKey: .backupSummary) ?? ""
        backupHealthyCount = try c.decodeIfPresent(Int.self, forKey: .backupHealthyCount) ?? 0
        backupTotalCount = try c.decodeIfPresent(Int.self, forKey: .backupTotalCount) ?? 0
        leases = try c.decodeIfPresent(ProxyLeaseStatus.self, forKey: .leases) ?? .zero
        blockReason = try c.decodeIfPresent(String.self, forKey: .blockReason)
        pendingChecks = try c.decodeIfPresent([String].self, forKey: .pendingChecks) ?? []
        failover = try c.decodeIfPresent(ProxyFailoverView.self, forKey: .failover) ?? .empty
        config = try c.decodeIfPresent(ProxyConfigSummary.self, forKey: .config) ?? .empty
    }

    var effectiveBoundaryNote: String {
        if !dnsBoundaryNote.isEmpty { return dnsBoundaryNote }
        return mode == .builtinAppOnly ? Self.defaultBuiltinBoundaryNote : Self.defaultExternalBoundaryNote
    }

    /// Exact backup summary invariant (§10.1): when primary node is available with zero
    /// confirmed backups, MUST display "当前节点可用，暂无可确认的备用节点".
    func displayBackupSummary(primaryAvailable: Bool) -> String {
        if primaryAvailable && backupHealthyCount == 0 {
            return Self.noConfirmedBackupCopy
        }
        if !backupSummary.isEmpty {
            return backupSummary
        }
        if primaryAvailable {
            let total = max(backupTotalCount, backupHealthyCount)
            return "当前节点可用，另有 \(backupHealthyCount)/\(total) 个已确认备用节点"
        }
        if backupHealthyCount > 0 {
            let total = max(backupTotalCount, backupHealthyCount)
            return "当前节点不可用，有 \(backupHealthyCount)/\(total) 个已确认备用节点可切换"
        }
        return "当前节点与备用节点均未确认可用"
    }
}

/// Member kind in `proxy.list`.
enum ProxyMemberKind: String, Codable, Equatable, Sendable {
    case leaf = "leaf"
    case group = "group"
}

/// Single-node delay probe state (`proxy.list` & `proxy.probe_delay`).
struct ProxyNodeProbeView: Codable, Equatable, Sendable {
    var state: String
    var delayMs: UInt64?
    var cooldownRemainingMs: UInt64
    var probedAtUnixSecs: UInt64?

    static let untested = ProxyNodeProbeView(
        state: "待测",
        delayMs: nil,
        cooldownRemainingMs: 0,
        probedAtUnixSecs: nil
    )

    enum CodingKeys: String, CodingKey {
        case state
        case delayMs = "delay_ms"
        case cooldownRemainingMs = "cooldown_remaining_ms"
        case probedAtUnixSecs = "probed_at_unix_secs"
    }

    init(
        state: String = "待测",
        delayMs: UInt64? = nil,
        cooldownRemainingMs: UInt64 = 0,
        probedAtUnixSecs: UInt64? = nil
    ) {
        self.state = state
        self.delayMs = delayMs
        self.cooldownRemainingMs = cooldownRemainingMs
        self.probedAtUnixSecs = probedAtUnixSecs
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        state = try c.decodeIfPresent(String.self, forKey: .state) ?? "待测"
        delayMs = try c.decodeIfPresent(UInt64.self, forKey: .delayMs)
        cooldownRemainingMs = try c.decodeIfPresent(UInt64.self, forKey: .cooldownRemainingMs) ?? 0
        probedAtUnixSecs = try c.decodeIfPresent(UInt64.self, forKey: .probedAtUnixSecs)
    }
}

/// Redacted proxy member in `proxy.list`. ZERO credential fields (no UUID/password/Reality keys).
struct ProxyMemberView: Codable, Equatable, Identifiable, Sendable {
    let name: String
    let kind: ProxyMemberKind
    let type: String
    let serverHint: String?
    let hostKind: String?
    let tls: Bool?
    var probe: ProxyNodeProbeView

    var id: String { name }
    var isLeaf: Bool { kind == .leaf }

    enum CodingKeys: String, CodingKey {
        case name
        case kind
        case type
        case serverHint = "server_hint"
        case hostKind = "host_kind"
        case tls
        case probe
    }

    init(
        name: String,
        kind: ProxyMemberKind,
        type: String,
        serverHint: String? = nil,
        hostKind: String? = nil,
        tls: Bool? = nil,
        probe: ProxyNodeProbeView = .untested
    ) {
        self.name = name
        self.kind = kind
        self.type = type
        self.serverHint = serverHint
        self.hostKind = hostKind
        self.tls = tls
        self.probe = probe
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = try c.decode(String.self, forKey: .name)
        kind = try c.decodeIfPresent(ProxyMemberKind.self, forKey: .kind) ?? .leaf
        type = try c.decodeIfPresent(String.self, forKey: .type) ?? ""
        serverHint = try c.decodeIfPresent(String.self, forKey: .serverHint)
        hostKind = try c.decodeIfPresent(String.self, forKey: .hostKind)
        tls = try c.decodeIfPresent(Bool.self, forKey: .tls)
        probe = try c.decodeIfPresent(ProxyNodeProbeView.self, forKey: .probe) ?? .untested
    }

    var hostKindLabel: String? {
        switch hostKind?.lowercased() {
        case "ip", "ipv4", "ipv6", "ip_literal": return "IP"
        case "domain", "hostname": return "域名"
        default: return nil
        }
    }
}

/// Redacted proxy group in `proxy.list`. ZERO credential fields.
struct ProxyGroupView: Codable, Equatable, Identifiable, Sendable {
    let name: String
    let type: String
    var current: String?
    let selectable: Bool
    var members: [ProxyMemberView]

    var id: String { name }

    enum CodingKeys: String, CodingKey {
        case name
        case type
        case current
        case selectable
        case members
    }

    init(
        name: String,
        type: String,
        current: String? = nil,
        selectable: Bool = false,
        members: [ProxyMemberView] = []
    ) {
        self.name = name
        self.type = type
        self.current = current
        self.selectable = selectable
        self.members = members
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = try c.decode(String.self, forKey: .name)
        type = try c.decodeIfPresent(String.self, forKey: .type) ?? ""
        current = try c.decodeIfPresent(String.self, forKey: .current)
        selectable = try c.decodeIfPresent(Bool.self, forKey: .selectable) ?? false
        members = try c.decodeIfPresent([ProxyMemberView].self, forKey: .members) ?? []
    }
}

/// Redacted response payload for `proxy.list`.
struct ProxyListResponse: Codable, Equatable, Sendable {
    let mode: ProxyModeKind
    let generation: UInt64
    let groupsRevision: UInt64
    let editable: Bool
    let readonlyReason: String?
    let entryGroup: String?
    let groups: [ProxyGroupView]

    enum CodingKeys: String, CodingKey {
        case mode
        case generation
        case groupsRevision = "groups_revision"
        case editable
        case readonlyReason = "readonly_reason"
        case entryGroup = "entry_group"
        case groups
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        mode = try c.decodeIfPresent(ProxyModeKind.self, forKey: .mode) ?? .externalTun
        generation = try c.decodeIfPresent(UInt64.self, forKey: .generation) ?? 0
        groupsRevision = try c.decodeIfPresent(UInt64.self, forKey: .groupsRevision) ?? 0
        editable = try c.decodeIfPresent(Bool.self, forKey: .editable) ?? false
        readonlyReason = try c.decodeIfPresent(String.self, forKey: .readonlyReason)
        entryGroup = try c.decodeIfPresent(String.self, forKey: .entryGroup)
        groups = try c.decodeIfPresent([ProxyGroupView].self, forKey: .groups) ?? []
    }
}

/// Offline import source category supported in 0.7.0 (ZERO remote subscription URLs).
enum ProxyImportSourceKind: String, Codable, Equatable, Sendable {
    case localYaml = "local_yaml"
    case nodeUris = "node_uris"
    case vergeOneShot = "verge_one_shot"

    var label: String {
        switch self {
        case .localYaml: return "本地 YAML 文件"
        case .nodeUris: return "粘贴节点链接"
        case .vergeOneShot: return "一次性读取本机 Verge"
        }
    }
}

/// Diagnostic entry kind reported in offline import preview.
enum ProxyImportEntryKind: String, Codable, Equatable, Sendable {
    case proxy = "proxy"
    case proxyGroup = "proxy_group"
    case line = "line"
    case topLevelField = "top_level_field"

    var label: String {
        switch self {
        case .proxy: return "节点"
        case .proxyGroup: return "代理组"
        case .line: return "行"
        case .topLevelField: return "顶层字段"
        }
    }
}

/// Redacted accepted entry record in import diagnostics.
struct ProxyImportAcceptedEntry: Codable, Equatable, Identifiable, Sendable {
    let kind: ProxyImportEntryKind
    let index: Int
    let name: String
    let protocolOrType: String
    let serverHint: String?

    var id: String { "\(kind.rawValue)-\(index)-\(name)" }

    enum CodingKeys: String, CodingKey {
        case kind
        case index
        case name
        case protocolOrType = "protocol_or_type"
        case serverHint = "server_hint"
    }
}

/// Redacted rejected entry record in import diagnostics.
struct ProxyImportRejectedEntry: Codable, Equatable, Identifiable, Sendable {
    let kind: ProxyImportEntryKind
    let index: Int
    let name: String?
    let code: String
    let reason: String

    var id: String { "\(kind.rawValue)-\(index)-\(code)-\(name ?? "")" }
}

/// Per-entry diagnostics returned inside `ProxyImportPreview`.
struct ProxyImportDiagnostics: Codable, Equatable, Sendable {
    let acceptedProxies: [ProxyImportAcceptedEntry]
    let rejectedProxies: [ProxyImportRejectedEntry]
    let acceptedGroups: [ProxyImportAcceptedEntry]
    let rejectedGroups: [ProxyImportRejectedEntry]
    let strippedFields: [String]
    let requiresBootstrapDns: Bool

    static let empty = ProxyImportDiagnostics(
        acceptedProxies: [],
        rejectedProxies: [],
        acceptedGroups: [],
        rejectedGroups: [],
        strippedFields: [],
        requiresBootstrapDns: false
    )

    enum CodingKeys: String, CodingKey {
        case acceptedProxies = "accepted_proxies"
        case rejectedProxies = "rejected_proxies"
        case acceptedGroups = "accepted_groups"
        case rejectedGroups = "rejected_groups"
        case strippedFields = "stripped_fields"
        case requiresBootstrapDns = "requires_bootstrap_dns"
    }

    init(
        acceptedProxies: [ProxyImportAcceptedEntry] = [],
        rejectedProxies: [ProxyImportRejectedEntry] = [],
        acceptedGroups: [ProxyImportAcceptedEntry] = [],
        rejectedGroups: [ProxyImportRejectedEntry] = [],
        strippedFields: [String] = [],
        requiresBootstrapDns: Bool = false
    ) {
        self.acceptedProxies = acceptedProxies
        self.rejectedProxies = rejectedProxies
        self.acceptedGroups = acceptedGroups
        self.rejectedGroups = rejectedGroups
        self.strippedFields = strippedFields
        self.requiresBootstrapDns = requiresBootstrapDns
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        acceptedProxies = try c.decodeIfPresent([ProxyImportAcceptedEntry].self, forKey: .acceptedProxies) ?? []
        rejectedProxies = try c.decodeIfPresent([ProxyImportRejectedEntry].self, forKey: .rejectedProxies) ?? []
        acceptedGroups = try c.decodeIfPresent([ProxyImportAcceptedEntry].self, forKey: .acceptedGroups) ?? []
        rejectedGroups = try c.decodeIfPresent([ProxyImportRejectedEntry].self, forKey: .rejectedGroups) ?? []
        strippedFields = try c.decodeIfPresent([String].self, forKey: .strippedFields) ?? []
        requiresBootstrapDns = try c.decodeIfPresent(Bool.self, forKey: .requiresBootstrapDns) ?? false
    }

    var allRejections: [ProxyImportRejectedEntry] {
        rejectedProxies + rejectedGroups
    }
}

/// Redacted proxy node preview item. ZERO credential fields.
struct ProxyImportNodeSummary: Codable, Equatable, Identifiable, Sendable {
    let name: String
    let `protocol`: String
    let serverHint: String
    let hostKind: String
    let network: String
    let tls: Bool
    let hasReality: Bool

    var id: String { name }

    enum CodingKeys: String, CodingKey {
        case name
        case `protocol` = "protocol"
        case serverHint = "server_hint"
        case hostKind = "host_kind"
        case network
        case tls
        case hasReality = "has_reality"
    }
}

/// Redacted proxy group preview item.
struct ProxyImportGroupSummary: Codable, Equatable, Identifiable, Sendable {
    let name: String
    let groupType: String
    let members: [String]

    var id: String { name }

    enum CodingKeys: String, CodingKey {
        case name
        case groupType = "group_type"
        case members
    }
}

/// Zero-credential two-step import preview returned by `proxy.import_preview` (§10.3).
struct ProxyImportPreview: Codable, Equatable, Sendable, CustomDebugStringConvertible {
    let previewToken: String
    let sourceKind: ProxyImportSourceKind
    let configDigestV2: String
    let entryGroup: String
    let bootstrapDnsPolicy: String
    let bootstrapNameservers: [String]
    let proxies: [ProxyImportNodeSummary]
    let groups: [ProxyImportGroupSummary]
    let diagnostics: ProxyImportDiagnostics
    let ttlSecs: UInt64
    let expiresAtNs: UInt64

    enum CodingKeys: String, CodingKey {
        case previewToken = "preview_token"
        case sourceKind = "source_kind"
        case configDigestV2 = "config_digest_v2"
        case entryGroup = "entry_group"
        case bootstrapDnsPolicy = "bootstrap_dns_policy"
        case bootstrapNameservers = "bootstrap_nameservers"
        case proxies
        case groups
        case diagnostics
        case ttlSecs = "ttl_secs"
        case expiresAtNs = "expires_at_ns"
    }

    init(
        previewToken: String,
        sourceKind: ProxyImportSourceKind,
        configDigestV2: String,
        entryGroup: String,
        bootstrapDnsPolicy: String,
        bootstrapNameservers: [String],
        proxies: [ProxyImportNodeSummary],
        groups: [ProxyImportGroupSummary],
        diagnostics: ProxyImportDiagnostics,
        ttlSecs: UInt64,
        expiresAtNs: UInt64
    ) {
        self.previewToken = previewToken
        self.sourceKind = sourceKind
        self.configDigestV2 = configDigestV2
        self.entryGroup = entryGroup
        self.bootstrapDnsPolicy = bootstrapDnsPolicy
        self.bootstrapNameservers = bootstrapNameservers
        self.proxies = proxies
        self.groups = groups
        self.diagnostics = diagnostics
        self.ttlSecs = ttlSecs
        self.expiresAtNs = expiresAtNs
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        previewToken = try c.decode(String.self, forKey: .previewToken)
        sourceKind = try c.decodeIfPresent(ProxyImportSourceKind.self, forKey: .sourceKind) ?? .localYaml
        configDigestV2 = try c.decode(String.self, forKey: .configDigestV2)
        entryGroup = try c.decodeIfPresent(String.self, forKey: .entryGroup) ?? ""
        bootstrapDnsPolicy = try c.decodeIfPresent(String.self, forKey: .bootstrapDnsPolicy)
            ?? ProxyBootstrapPolicy.ipOnlyZeroBootstrapDns.rawValue
        bootstrapNameservers = try c.decodeIfPresent([String].self, forKey: .bootstrapNameservers) ?? []
        proxies = try c.decodeIfPresent([ProxyImportNodeSummary].self, forKey: .proxies) ?? []
        groups = try c.decodeIfPresent([ProxyImportGroupSummary].self, forKey: .groups) ?? []
        diagnostics = try c.decodeIfPresent(ProxyImportDiagnostics.self, forKey: .diagnostics) ?? .empty
        ttlSecs = try c.decodeIfPresent(UInt64.self, forKey: .ttlSecs) ?? 120
        expiresAtNs = try c.decodeIfPresent(UInt64.self, forKey: .expiresAtNs) ?? 0
    }

    var debugDescription: String {
        "ProxyImportPreview(sourceKind: \(sourceKind.rawValue), digest: \(ProxyDigestFormatter.truncated(configDigestV2)), entryGroup: \(entryGroup), proxies: \(proxies.count), groups: \(groups.count), previewToken: [REDACTED])"
    }

    var resolvedBootstrapPolicy: ProxyBootstrapPolicy? {
        ProxyBootstrapPolicy(rawValue: bootstrapDnsPolicy)
    }
}

/// Zero-credential response for `proxy.rollback_info` (§10.3).
struct ProxyRollbackInfo: Codable, Equatable, Sendable {
    let rollbackAvailable: Bool
    let active: ProxySnapshotMetadata?
    let previous: ProxySnapshotMetadata?

    static let empty = ProxyRollbackInfo(rollbackAvailable: false, active: nil, previous: nil)

    enum CodingKeys: String, CodingKey {
        case rollbackAvailable = "rollback_available"
        case active
        case previous
    }

    init(rollbackAvailable: Bool, active: ProxySnapshotMetadata?, previous: ProxySnapshotMetadata?) {
        self.rollbackAvailable = rollbackAvailable
        self.active = active
        self.previous = previous
    }

    init(from config: ProxyConfigSummary) {
        self.rollbackAvailable = config.rollbackAvailable
        self.active = config.activeSnapshot
        self.previous = config.previousSnapshot
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        rollbackAvailable = try c.decodeIfPresent(Bool.self, forKey: .rollbackAvailable) ?? false
        active = try c.decodeIfPresent(ProxySnapshotMetadata.self, forKey: .active)
        previous = try c.decodeIfPresent(ProxySnapshotMetadata.self, forKey: .previous)
    }
}

/// Reply payload for `proxy.set_mode`.
struct ProxySetModeResult: Codable, Equatable, Sendable {
    let mode: ProxyModeKind
    let generation: UInt64
    let groupsRevision: UInt64
    let restartRequired: Bool
    let message: String

    enum CodingKeys: String, CodingKey {
        case mode
        case generation
        case groupsRevision = "groups_revision"
        case restartRequired = "restart_required"
        case message
    }
}

/// Reply payload for `proxy.select`.
struct ProxySelectResult: Codable, Equatable, Sendable {
    let group: String
    let node: String
    let generation: UInt64
    let groupsRevision: UInt64
    let selectionMode: ProxySelectionMode

    enum CodingKeys: String, CodingKey {
        case group
        case node
        case generation
        case groupsRevision = "groups_revision"
        case selectionMode = "selection_mode"
    }
}

/// Reply payload for `proxy.probe_delay`.
struct ProxyProbeDelayResult: Codable, Equatable, Sendable {
    let node: String
    let testURL: String
    let delayMs: UInt64
    let probedAtNs: UInt64
    let cooldownMs: UInt64

    enum CodingKeys: String, CodingKey {
        case node
        case testURL = "test_url"
        case delayMs = "delay_ms"
        case probedAtNs = "probed_at_ns"
        case cooldownMs = "cooldown_ms"
    }
}

/// Reply payload for `proxy.trust_failover` and `proxy.revoke_failover_trust`.
struct ProxyFailoverMutationResult: Codable, Equatable, Sendable {
    let generation: UInt64
    let failover: ProxyFailoverView
}

/// Reply payload for `proxy.import_commit`.
struct ProxyImportCommitResult: Codable, Equatable, Sendable {
    let generation: UInt64
    let groupsRevision: UInt64
    let snapshot: ProxySnapshotMetadata
    let reloadedCore: Bool
    let failoverReviewRequired: Bool

    enum CodingKeys: String, CodingKey {
        case generation
        case groupsRevision = "groups_revision"
        case snapshot
        case reloadedCore = "reloaded_core"
        case failoverReviewRequired = "failover_review_required"
    }
}

/// Reply payload for `proxy.cm_import` (self-developed pure-Rust `cm-core` profile/URI import).
struct ProxyCmImportResult: Codable, Equatable, Sendable {
    let digestV2: String
    let nodeCount: Int
    let activeNode: String
    let activeProtocol: String
    let generation: UInt64
    let groupsRevision: UInt64

    enum CodingKeys: String, CodingKey {
        case digestV2 = "digest_v2"
        case nodeCount = "node_count"
        case activeNode = "active_node"
        case activeProtocol = "active_protocol"
        case generation
        case groupsRevision = "groups_revision"
    }
}

/// Reply payload for `proxy.rollback`.
struct ProxyRollbackResult: Codable, Equatable, Sendable {
    let generation: UInt64
    let groupsRevision: UInt64
    let snapshot: ProxySnapshotMetadata
    let reloadedCore: Bool
    let failoverReviewRequired: Bool

    enum CodingKeys: String, CodingKey {
        case generation
        case groupsRevision = "groups_revision"
        case snapshot
        case reloadedCore = "reloaded_core"
        case failoverReviewRequired = "failover_review_required"
    }
}

// MARK: - Bootstrap DNS Selection & Validated Presets (§6.3)

/// Explicit wire payload for `bootstrap_dns` in `proxy.import_preview` (aligns with `yaml_import.rs`).
enum ProxyBootstrapDnsSelection: Equatable, Sendable {
    case ipOnlyZeroBootstrap
    case explicitBootstrapDns(nameservers: [String])

    func wirePayload() -> [String: Any] {
        switch self {
        case .ipOnlyZeroBootstrap:
            return ["policy": "ip_only_zero_bootstrap"]
        case .explicitBootstrapDns(let nameservers):
            return [
                "policy": "explicit_bootstrap_dns",
                "nameservers": nameservers
            ]
        }
    }
}

/// Curated IP-literal DoH bootstrap DNS presets covering domestic and international reachability (§6.3).
struct ProxyBootstrapDnsPreset: Identifiable, Equatable, Sendable {
    let id: String
    let label: String
    let url: String

    static let all: [ProxyBootstrapDnsPreset] = [
        ProxyBootstrapDnsPreset(id: "ali-1", label: "阿里 DNS (223.5.5.5)", url: "https://223.5.5.5/dns-query"),
        ProxyBootstrapDnsPreset(id: "ali-2", label: "阿里 DNS 备用 (223.6.6.6)", url: "https://223.6.6.6/dns-query"),
        ProxyBootstrapDnsPreset(id: "dnspod", label: "DNSPod (1.12.12.12)", url: "https://1.12.12.12/dns-query"),
        ProxyBootstrapDnsPreset(id: "cf-1", label: "Cloudflare (1.1.1.1)", url: "https://1.1.1.1/dns-query"),
        ProxyBootstrapDnsPreset(id: "cf-2", label: "Cloudflare 备用 (1.0.0.1)", url: "https://1.0.0.1/dns-query"),
        ProxyBootstrapDnsPreset(id: "quad9-1", label: "Quad9 (9.9.9.9)", url: "https://9.9.9.9/dns-query"),
        ProxyBootstrapDnsPreset(id: "quad9-2", label: "Quad9 备用 (149.112.112.112)", url: "https://149.112.112.112/dns-query"),
        ProxyBootstrapDnsPreset(id: "google-1", label: "Google (8.8.8.8)", url: "https://8.8.8.8/dns-query"),
        ProxyBootstrapDnsPreset(id: "google-2", label: "Google 备用 (8.8.4.4)", url: "https://8.8.4.4/dns-query")
    ]
}

// MARK: - Canonical 16 Error Codes (§10.3)

enum ProxyRpcErrorCode: String, Codable, Equatable, CaseIterable, Sendable {
    case unauthorized = "E_UNAUTHORIZED"
    case frameTooLarge = "E_FRAME_TOO_LARGE"
    case unknownAction = "E_UNKNOWN_ACTION"
    case staleGeneration = "E_STALE_GENERATION"
    case digestMismatch = "E_DIGEST_MISMATCH"
    case previewExpired = "E_PREVIEW_EXPIRED"
    case subscriptionUnsupportedIn07 = "E_SUBSCRIPTION_UNSUPPORTED_IN_0_7"
    case unsupportedProtocol = "E_UNSUPPORTED_PROTOCOL"
    case dnsBootstrapRequired = "E_DNS_BOOTSTRAP_REQUIRED"
    case groupUnshared = "E_GROUP_UNSHARED"
    case invalidNode = "E_INVALID_NODE"
    case rateLimited = "E_RATE_LIMITED"
    case noBuiltinConfig = "E_NO_BUILTIN_CONFIG"
    case binaryUntrusted = "E_BINARY_UNTRUSTED"
    case noRollbackSnapshot = "E_NO_ROLLBACK_SNAPSHOT"
    case helperRejected = "E_HELPER_REJECTED"

    var defaultMessage: String {
        switch self {
        case .unauthorized:
            return "控制通道未认证或会话已失效，请重试。"
        case .frameTooLarge:
            return "配置体积超过 512 KiB 上限，请精简后再试。"
        case .unknownAction:
            return "当前网关版本不支持该代理操作。"
        case .staleGeneration:
            return "代理状态已更新，请刷新后再执行该操作。"
        case .digestMismatch:
            return "配置摘要（Config Digest V2）已变化，操作已安全中止，请重新预览或复核。"
        case .previewExpired:
            return "导入预览已过期（120 秒），请重新预览后再提交。"
        case .subscriptionUnsupportedIn07:
            return "0.7.0 不支持远程订阅 URL（计划于 0.8.0 提供），请使用本地 YAML 文件或粘贴 vless:// / trojan:// 链接。"
        case .unsupportedProtocol:
            return "包含不支持的代理协议（0.7.0 仅支持 VLESS 与 Trojan）。"
        case .dnsBootstrapRequired:
            return "配置包含域名型代理节点，请先在下方选择显式 IP 字面量 DoH/DoT 引导 DNS 后重新预览。"
        case .groupUnshared:
            return "当前外部代理组与宿主机其他规则共享，已锁定只读，不可在此切换节点。"
        case .invalidNode:
            return "节点参数或配置文件未通过安全白名单校验。"
        case .rateLimited:
            return "单节点测速冷却中（每节点 3 秒间隔、同时仅 1 路），请稍后再试。"
        case .noBuiltinConfig:
            return "尚未导入已验证的内置本地配置，请先导入配置。"
        case .binaryUntrusted:
            return "内置 Mihomo 二进制未通过签名或完整性校验，已拒绝启动。"
        case .noRollbackSnapshot:
            return "没有可用的上一份已验证配置快照可供回滚。"
        case .helperRejected:
            return "保护助手拒绝或未能完成该请求，请确认系统保护处于运行状态。"
        }
    }
}

struct ProxyRpcError: Error, LocalizedError, Equatable, Sendable {
    let code: ProxyRpcErrorCode?
    let message: String
    let retryAfterMs: UInt64?

    init(code: ProxyRpcErrorCode?, message: String? = nil, retryAfterMs: UInt64? = nil) {
        self.code = code
        if let message, !message.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            self.message = message
        } else {
            self.message = code?.defaultMessage ?? "代理请求失败。"
        }
        self.retryAfterMs = retryAfterMs
    }

    init(codeString: String?, message: String? = nil, retryAfterMs: UInt64? = nil) {
        let parsed = codeString.flatMap(ProxyRpcErrorCode.init(rawValue:))
        self.init(code: parsed, message: message, retryAfterMs: retryAfterMs)
    }

    var errorDescription: String? {
        if let code {
            if code == .subscriptionUnsupportedIn07 || code == .dnsBootstrapRequired || code == .groupUnshared {
                return code.defaultMessage
            }
            return message.isEmpty ? code.defaultMessage : message
        }
        return message
    }

    /// Normalize errors thrown by either a `ProxyRpcError`-emitting bridge or a raw
    /// `ControlSocketError` / `ControlSocketRPCError` transport without coupling compile units.
    static func from(_ error: Error) -> ProxyRpcError {
        if let rpc = error as? ProxyRpcError {
            return rpc
        }
        let rawText = error.localizedDescription.trimmingCharacters(in: .whitespacesAndNewlines)
        for known in ProxyRpcErrorCode.allCases {
            let prefix = known.rawValue
            if rawText == prefix {
                return ProxyRpcError(code: known, message: nil)
            }
            if rawText.hasPrefix(prefix + ":") {
                let detail = rawText.dropFirst(prefix.count + 1).trimmingCharacters(in: .whitespacesAndNewlines)
                return ProxyRpcError(code: known, message: detail.isEmpty ? nil : detail)
            }
        }
        return ProxyRpcError(code: nil, message: rawText.isEmpty ? "代理请求失败。" : rawText)
    }
}

// MARK: - Formatting Helpers (Private)

private enum ProxyDigestFormatter {
    static func isValidHex(_ value: String?) -> Bool {
        guard let value, value.count == 64 else { return false }
        return value.unicodeScalars.allSatisfy { scalar in
            (scalar.value >= 0x30 && scalar.value <= 0x39) ||
            (scalar.value >= 0x61 && scalar.value <= 0x66)
        }
    }

    static func truncated(_ hex: String?) -> String {
        guard let hex, !hex.isEmpty else { return "—" }
        let cleaned = hex.hasPrefix("v2:") ? String(hex.dropFirst(3)) : hex
        guard cleaned.count > 20 else { return "v2:\(cleaned)" }
        let head = cleaned.prefix(12)
        let tail = cleaned.suffix(8)
        return "v2:\(head)…\(tail)"
    }

    static func timestamp(_ unixSecs: UInt64?) -> String {
        guard let unixSecs, unixSecs > 0 else { return "—" }
        let date = Date(timeIntervalSince1970: TimeInterval(unixSecs))
        return date.formatted(
            Date.FormatStyle()
                .year()
                .month(.twoDigits)
                .day(.twoDigits)
                .hour(.twoDigits(amPM: .omitted))
                .minute(.twoDigits)
                .locale(Locale(identifier: "zh_CN"))
        )
    }

    static func decode<T: Decodable>(_ type: T.Type, from object: Any) throws -> T {
        guard JSONSerialization.isValidJSONObject(object) else {
            throw DecodingError.dataCorrupted(
                DecodingError.Context(
                    codingPath: [],
                    debugDescription: "Top-level object is not valid JSON for \(T.self)"
                )
            )
        }
        let data = try JSONSerialization.data(withJSONObject: object)
        return try JSONDecoder().decode(T.self, from: data)
    }
}

// MARK: - ProxyStore (State + On-Demand RPC Coordinator)

@MainActor final class ProxyStore: ObservableObject {
    typealias RPCHandler = @MainActor (_ action: String, _ payload: [String: Any]) async throws -> [String: Any]

    static let maxImportInputBytes = 512 * 1024
    static let defaultProbeCooldownSecs: TimeInterval = 3.0

    @Published var status: ProxyStatusSummary = .default
    @Published var statusUpdatedAt: Date = Date()
    @Published var gatewayReady: Bool = false
    @Published var manualBlocked: Bool = false
    @Published var firewallActive: Bool = false
    @Published var gatewayConnected: Bool = false

    @Published var groups: [ProxyGroupView] = []
    @Published var listEditable: Bool = false
    @Published var listReadonlyReason: String? = nil
    @Published var listEntryGroup: String? = nil
    @Published var loadingList: Bool = false

    @Published var rollbackInfo: ProxyRollbackInfo = .empty
    @Published var loadingRollbackInfo: Bool = false

    @Published var probingNode: String? = nil
    @Published var probeCooldownUntil: [String: Date] = [:]
    @Published var busyAction: String? = nil
    @Published var bannerMessage: String? = nil
    @Published var bannerIsError: Bool = false
    @Published var cmCoreLastImport: ProxyCmImportResult? = nil

    // Multi-hop chains & residential nodes (zero-secret summaries only)
    @Published var chainConfigured: Bool = false
    @Published var chainActiveNode: String? = nil
    @Published var chainDigestV2: String? = nil
    @Published var chainNodes: [CoreNodeSummaryDTO] = []
    @Published var lastMihomoSkipped: [MihomoSkippedNodeDTO] = []
    @Published var lastMihomoChainCount: Int = 0
    @Published var loadingChains: Bool = false
    @Published var probingChainNode: String? = nil
    @Published var chainProbeResults: [String: ChainProbeResultDTO] = [:]

    /// Wired by `GuardModel` to dispatch authenticated NDJSON v2 RPCs over `console-v2.sock`.
    var rpcHandler: RPCHandler?

    private var loadedGroupsRevision: UInt64?
    private var loadedMode: ProxyModeKind?
    private var isPageVisible = false
    private var listRefreshTask: Task<Void, Never>?
    private var cmCoreImported = false

    init(rpcHandler: RPCHandler? = nil) {
        self.rpcHandler = rpcHandler
    }

    var cmCoreGroup: ProxyGroupView? {
        groups.first(where: { $0.name == "cm-core" })
    }

    var isCmCoreConfigured: Bool {
        if let group = cmCoreGroup, !group.members.isEmpty { return true }
        if status.entryGroup == "cm-core" || listEntryGroup == "cm-core" { return true }
        if cmCoreImported || cmCoreLastImport != nil { return true }
        return status.builtinConfigured && status.config.activeSnapshotId == nil
    }

    var isCmCoreActive: Bool {
        status.entryGroup == "cm-core"
            || listEntryGroup == "cm-core"
            || (status.mode == .builtinAppOnly && isCmCoreConfigured)
    }

    var primaryNodeAvailable: Bool {
        if manualBlocked { return false }
        if gatewayReady { return true }
        return status.controllerOK && status.blockReason == nil && status.activeLeaf != nil
    }

    /// Consume a 500ms `status` broadcast dictionary from `console-v2.sock`.
    /// Strictly lightweight: only triggers on-demand `proxy.list` when `ProxyPage`
    /// is visible and `groups_revision` (or mode) actually changed.
    func applyStatusEvent(_ dict: [String: Any]) {
        let ready = dict["ready"] as? Bool ?? false
        let manual = dict["manual"] as? Bool ?? false
        let firewall = dict["firewall"] as? Bool ?? false

        if let proxyObj = dict["proxy"],
           let decoded = try? ProxyDigestFormatter.decode(ProxyStatusSummary.self, from: proxyObj) {
            applyStatusSummary(decoded, ready: ready, manual: manual, firewall: firewall, connected: true)
        } else {
            gatewayReady = ready
            manualBlocked = manual
            firewallActive = firewall
            gatewayConnected = true
            statusUpdatedAt = Date()
        }
    }

    /// Consume a strongly-typed `ProxyStatusSummary` snapshot.
    func applyStatusSummary(
        _ summary: ProxyStatusSummary,
        ready: Bool,
        manual: Bool,
        firewall: Bool,
        connected: Bool = true
    ) {
        let revisionChanged = (loadedGroupsRevision != summary.groupsRevision) || (loadedMode != summary.mode)
        status = summary
        statusUpdatedAt = Date()
        gatewayReady = ready
        manualBlocked = manual
        firewallActive = firewall
        gatewayConnected = connected

        // Keep rollback summary synchronized with the lightweight status broadcast.
        let broadcastRollback = ProxyRollbackInfo(from: summary.config)
        if rollbackInfo != broadcastRollback {
            rollbackInfo = broadcastRollback
        }

        if isPageVisible && revisionChanged && !loadingList && rpcHandler != nil {
            scheduleListRefresh()
        }
    }

    func resetOnDisconnect() {
        gatewayConnected = false
        gatewayReady = false
        busyAction = nil
        probingNode = nil
        loadingList = false
        loadingRollbackInfo = false
        cmCoreImported = false
        cmCoreLastImport = nil
        chainConfigured = false
        chainActiveNode = nil
        chainDigestV2 = nil
        chainNodes = []
        lastMihomoSkipped = []
        lastMihomoChainCount = 0
        loadingChains = false
        probingChainNode = nil
        chainProbeResults = [:]
        listRefreshTask?.cancel()
        listRefreshTask = nil
    }

    func onPageAppear() {
        isPageVisible = true
        guard rpcHandler != nil else { return }
        scheduleListRefresh()
        Task { await refreshRollbackInfo() }
        Task { await refreshChains() }
    }

    func onPageDisappear() {
        isPageVisible = false
        listRefreshTask?.cancel()
        listRefreshTask = nil
    }

    func clearBanner() {
        bannerMessage = nil
        bannerIsError = false
    }

    func cooldownRemainingSeconds(for node: String, at now: Date) -> Int {
        guard let until = probeCooldownUntil[node], until > now else { return 0 }
        return max(1, Int(ceil(until.timeIntervalSince(now))))
    }

    private func scheduleListRefresh() {
        listRefreshTask?.cancel()
        listRefreshTask = Task { [weak self] in
            await self?.refreshList(force: false)
        }
    }

    private func invoke(_ action: String, payload: [String: Any] = [:]) async throws -> [String: Any] {
        guard let handler = rpcHandler else {
            throw ProxyRpcError(code: .unauthorized, message: "控制台尚未连接到网关控制通道。")
        }
        return try await handler(action, payload)
    }

    private func setFeedback(_ message: String, isError: Bool) {
        bannerMessage = message
        bannerIsError = isError
    }

    private func describeError(_ error: Error) -> String {
        ProxyRpcError.from(error).localizedDescription
    }

    // MARK: - On-Demand RPCs (10 actions covering §10.3)

    func refreshList(force: Bool = false) async {
        if loadingList && !force { return }
        loadingList = true
        defer { loadingList = false }
        do {
            let raw = try await invoke("proxy.list")
            let response = try ProxyDigestFormatter.decode(ProxyListResponse.self, from: raw)
            groups = response.groups
            listEditable = response.editable
            listReadonlyReason = response.readonlyReason
            listEntryGroup = response.entryGroup
            loadedGroupsRevision = response.groupsRevision
            loadedMode = response.mode

            let hasCmCoreNodes = response.groups.contains(where: { $0.name == "cm-core" && !$0.members.isEmpty })
            syncStatusMetadata(
                generation: response.generation,
                groupsRevision: response.groupsRevision,
                mode: raw["mode"] != nil ? response.mode : nil,
                builtinConfigured: hasCmCoreNodes ? true : nil,
                entryGroup: response.entryGroup
            )

            let now = Date()
            for group in response.groups {
                for member in group.members where member.probe.cooldownRemainingMs > 0 {
                    let serverUntil = now.addingTimeInterval(Double(member.probe.cooldownRemainingMs) / 1000.0)
                    if let existing = probeCooldownUntil[member.name] {
                        probeCooldownUntil[member.name] = max(existing, serverUntil)
                    } else {
                        probeCooldownUntil[member.name] = serverUntil
                    }
                }
            }
        } catch is CancellationError {
            return
        } catch {
            if force {
                setFeedback(describeError(error), isError: true)
            }
        }
    }

    func setMode(_ target: ProxyModeKind, acknowledgeExperimental: Bool) async {
        guard busyAction == nil else { return }
        busyAction = "proxy.set_mode"
        clearBanner()
        defer { busyAction = nil }
        do {
            let payload: [String: Any] = [
                "expected_generation": status.generation,
                "mode": target.rawValue,
                "acknowledge_experimental": acknowledgeExperimental
            ]
            let raw = try await invoke("proxy.set_mode", payload: payload)
            let result = try ProxyDigestFormatter.decode(ProxySetModeResult.self, from: raw)
            syncStatusMetadata(
                generation: result.generation,
                groupsRevision: result.groupsRevision,
                mode: result.mode
            )
            let msg = result.message.isEmpty
                ? "已切换到\(result.mode.shortTitle)，现有连接已阻断，等待重新通过检查。"
                : result.message
            setFeedback(msg, isError: false)
            loadedGroupsRevision = nil
            await refreshList(force: false)
            await refreshRollbackInfo()
        } catch is CancellationError {
            return
        } catch {
            setFeedback(describeError(error), isError: true)
        }
    }

    func selectNode(group: String, node: String) async {
        guard busyAction == nil else { return }
        busyAction = "proxy.select"
        clearBanner()
        defer { busyAction = nil }
        do {
            let payload: [String: Any] = [
                "expected_generation": status.generation,
                "group": group,
                "node": node
            ]
            let raw = try await invoke("proxy.select", payload: payload)
            let result = try ProxyDigestFormatter.decode(ProxySelectResult.self, from: raw)
            if let idx = groups.firstIndex(where: { $0.name == result.group }) {
                groups[idx].current = result.node
            }
            loadedGroupsRevision = result.groupsRevision
            syncStatusMetadata(
                generation: result.generation,
                groupsRevision: result.groupsRevision,
                entryGroup: result.group,
                activeLeaf: result.node,
                selectionMode: result.selectionMode
            )
            setFeedback("已将「\(result.group)」切换到「\(result.node)」（固定节点），等待路径复核。", isError: false)
        } catch is CancellationError {
            return
        } catch {
            setFeedback(describeError(error), isError: true)
        }
    }

    /// Single-node delay probe (1 concurrent, 3s per-node cooldown, never grants/extends leases).
    func probeDelay(node: String) async {
        guard probingNode == nil else { return }
        let now = Date()
        if let until = probeCooldownUntil[node], until > now {
            return
        }
        probingNode = node
        defer { probingNode = nil }
        do {
            let raw = try await invoke("proxy.probe_delay", payload: ["node": node])
            let result = try ProxyDigestFormatter.decode(ProxyProbeDelayResult.self, from: raw)
            let cooldownSec = max(Self.defaultProbeCooldownSecs, Double(result.cooldownMs) / 1000.0)
            probeCooldownUntil[node] = Date().addingTimeInterval(cooldownSec)
            updateNodeProbe(
                node: result.node,
                probe: ProxyNodeProbeView(
                    state: "ok",
                    delayMs: result.delayMs,
                    cooldownRemainingMs: result.cooldownMs,
                    probedAtUnixSecs: UInt64(Date().timeIntervalSince1970)
                )
            )
        } catch is CancellationError {
            return
        } catch {
            let rpcErr = ProxyRpcError.from(error)
            if rpcErr.code == .rateLimited {
                let retrySec = max(Self.defaultProbeCooldownSecs, Double(rpcErr.retryAfterMs ?? 3000) / 1000.0)
                probeCooldownUntil[node] = Date().addingTimeInterval(retrySec)
                setFeedback(rpcErr.localizedDescription, isError: true)
            } else {
                probeCooldownUntil[node] = Date().addingTimeInterval(Self.defaultProbeCooldownSecs)
                updateNodeProbe(
                    node: node,
                    probe: ProxyNodeProbeView(
                        state: "未响应",
                        delayMs: nil,
                        cooldownRemainingMs: 3000,
                        probedAtUnixSecs: UInt64(Date().timeIntervalSince1970)
                    )
                )
                setFeedback("节点「\(node)」测速失败：\(rpcErr.localizedDescription)", isError: true)
            }
        }
    }

    private func updateNodeProbe(node: String, probe: ProxyNodeProbeView) {
        for gIndex in groups.indices {
            for mIndex in groups[gIndex].members.indices where groups[gIndex].members[mIndex].name == node {
                groups[gIndex].members[mIndex].probe = probe
            }
        }
    }

    func trustFailover(expectedDigest: String) async {
        guard busyAction == nil else { return }
        busyAction = "proxy.trust_failover"
        clearBanner()
        defer { busyAction = nil }
        do {
            let payload: [String: Any] = [
                "expected_generation": status.generation,
                "expected_digest": expectedDigest
            ]
            let raw = try await invoke("proxy.trust_failover", payload: payload)
            let result = try ProxyDigestFormatter.decode(ProxyFailoverMutationResult.self, from: raw)
            updateFailoverView(result.failover, generation: result.generation)
            setFeedback("已登记当前自动切换组（Config Digest V2: \(ProxyDigestFormatter.truncated(expectedDigest))）。", isError: false)
        } catch {
            setFeedback(describeError(error), isError: true)
        }
    }

    func revokeFailoverTrust() async {
        guard busyAction == nil else { return }
        busyAction = "proxy.revoke_failover_trust"
        clearBanner()
        defer { busyAction = nil }
        do {
            let payload: [String: Any] = [
                "expected_generation": status.generation
            ]
            let raw = try await invoke("proxy.revoke_failover_trust", payload: payload)
            let result = try ProxyDigestFormatter.decode(ProxyFailoverMutationResult.self, from: raw)
            updateFailoverView(result.failover, generation: result.generation)
            setFeedback("已撤销当前模式的自动切换组信任。", isError: false)
        } catch {
            setFeedback(describeError(error), isError: true)
        }
    }

    func syncStatusMetadata(
        generation: UInt64? = nil,
        groupsRevision: UInt64? = nil,
        mode: ProxyModeKind? = nil,
        builtinConfigured: Bool? = nil,
        entryGroup: String? = nil,
        activeLeaf: String? = nil,
        activeProtocol: String? = nil,
        selectionMode: ProxySelectionMode? = nil,
        failover: ProxyFailoverView? = nil
    ) {
        let nextMode = mode ?? status.mode
        let nextGeneration = generation.map { max(status.generation, $0) } ?? status.generation
        let nextGroupsRevision = groupsRevision.map { max(status.groupsRevision, $0) } ?? status.groupsRevision
        status = ProxyStatusSummary(
            mode: nextMode,
            modeExperimental: mode.map(\.isExperimental) ?? status.modeExperimental,
            builtinAvailable: status.builtinAvailable,
            builtinConfigured: builtinConfigured ?? status.builtinConfigured,
            dnsCaptureVerified: status.dnsCaptureVerified,
            dnsBoundaryNote: mode != nil
                ? (nextMode == .builtinAppOnly ? ProxyStatusSummary.defaultBuiltinBoundaryNote : ProxyStatusSummary.defaultExternalBoundaryNote)
                : status.dnsBoundaryNote,
            dnsBootstrapPolicy: status.dnsBootstrapPolicy,
            generation: nextGeneration,
            groupsRevision: nextGroupsRevision,
            controllerOK: status.controllerOK,
            upstreamPort: mode?.upstreamPort ?? status.upstreamPort,
            entryGroup: entryGroup ?? status.entryGroup,
            activeLeaf: activeLeaf ?? status.activeLeaf,
            activeProtocol: activeProtocol ?? status.activeProtocol,
            selectionMode: selectionMode ?? status.selectionMode,
            backupSummary: status.backupSummary,
            backupHealthyCount: status.backupHealthyCount,
            backupTotalCount: status.backupTotalCount,
            leases: status.leases,
            blockReason: status.blockReason,
            pendingChecks: status.pendingChecks,
            failover: failover ?? status.failover,
            config: status.config
        )
    }

    private func updateFailoverView(_ failover: ProxyFailoverView, generation: UInt64) {
        syncStatusMetadata(generation: generation, failover: failover)
    }

    /// Step 1 of two-step offline import: sends raw bytes/URIs (or Verge one-shot request)
    /// to `proxy.import_preview` and returns a strictly zero-credential `ProxyImportPreview`.
    func importPreview(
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
            guard rawData.count <= Self.maxImportInputBytes else {
                throw ProxyRpcError(code: .frameTooLarge)
            }
            payload["content_base64"] = rawData.base64EncodedString()
        } else if sourceKind != .vergeOneShot {
            throw ProxyRpcError(code: .invalidNode, message: "请先选择本地 YAML 文件或粘贴节点链接。")
        }
        if let entryGroup, !entryGroup.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            payload["entry_group"] = entryGroup.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        let raw = try await invoke("proxy.import_preview", payload: payload)
        return try ProxyDigestFormatter.decode(ProxyImportPreview.self, from: raw)
    }

    /// Step 2 of two-step offline import: commits the preview token bound to `expected_digest`.
    func importCommit(preview: ProxyImportPreview) async throws -> ProxyImportCommitResult {
        let payload: [String: Any] = [
            "expected_generation": status.generation,
            "preview_token": preview.previewToken,
            "expected_digest": preview.configDigestV2
        ]
        let raw = try await invoke("proxy.import_commit", payload: payload)
        let result = try ProxyDigestFormatter.decode(ProxyImportCommitResult.self, from: raw)
        syncStatusMetadata(
            generation: result.generation,
            groupsRevision: result.groupsRevision,
            builtinConfigured: true,
            entryGroup: result.snapshot.entryGroup.isEmpty ? nil : result.snapshot.entryGroup
        )
        var msg = "已提交内置配置快照（\(result.snapshot.nodeCount) 个节点，\(ProxyDigestFormatter.truncated(result.snapshot.digestV2))）。"
        if result.failoverReviewRequired {
            msg += " 自动切换组摘要已变更，请在「可信自动切换组」中复核。"
        }
        setFeedback(msg, isError: false)
        loadedGroupsRevision = nil
        await refreshRollbackInfo()
        await refreshList(force: false)
        return result
    }

    /// Heuristic detector matching `gateway-rs/src/mihomo_compat.rs::looks_like_mihomo_yaml`.
    static func looksLikeMihomoYaml(_ text: String) -> Bool {
        var trimmed = text
        if trimmed.hasPrefix("\u{FEFF}") {
            trimmed.removeFirst()
        }
        trimmed = trimmed.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.hasPrefix("{"), !trimmed.hasPrefix("[") else {
            return false
        }
        let lines = trimmed.components(separatedBy: .newlines)
        if let first = lines
            .map({ $0.trimmingCharacters(in: .whitespaces) })
            .first(where: { !$0.isEmpty && !$0.hasPrefix("#") }),
           first.contains("://"),
           !first.hasPrefix("proxies:")
        {
            return false
        }
        return lines.contains { rawLine in
            var noBom = rawLine
            if noBom.hasPrefix("\u{FEFF}") {
                noBom.removeFirst()
            }
            let s = noBom.trimmingCharacters(in: .whitespaces)
            if s.hasPrefix("#") {
                return false
            }
            return noBom.hasPrefix("proxies:") || noBom.hasPrefix("proxies :") || s == "proxies:"
        }
    }

    /// Import an `airlock://`, `cm://`, `vless://`, `hysteria2://`, `hy2://`, `tuic://`,
    /// `trojan://`, `vmess://`, `ss://`, `socks5://`, `http://`, `https://` URI,
    /// `client-profile.json`, or Mihomo/Clash YAML directly into the pure-Rust Airlock engine.
    func importCmCore(content: String) async throws -> ProxyCmImportResult {
        let trimmed = content.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw ProxyRpcError(code: .invalidNode, message: "请输入 airlock://、cm://、vless://、hysteria2://、hy2://、tuic://、trojan://、vmess://、ss://、socks5://、http://、https:// 链接、client-profile.json 或 Mihomo/Clash YAML 内容。")
        }
        guard trimmed.utf8.count <= Self.maxImportInputBytes else {
            throw ProxyRpcError(code: .frameTooLarge)
        }
        let raw = try await invoke("proxy.cm_import", payload: ["content": trimmed])
        let result = try ProxyDigestFormatter.decode(ProxyCmImportResult.self, from: raw)
        cmCoreImported = true
        cmCoreLastImport = result
        syncStatusMetadata(
            generation: result.generation,
            groupsRevision: result.groupsRevision,
            builtinConfigured: true,
            entryGroup: status.mode == .builtinAppOnly ? "cm-core" : nil,
            activeLeaf: status.mode == .builtinAppOnly ? result.activeNode : nil,
            activeProtocol: status.mode == .builtinAppOnly ? result.activeProtocol : nil
        )
        setFeedback(
            "已导入 Airlock 内核配置：\(result.nodeCount) 个节点，当前节点「\(result.activeNode)」(\(result.activeProtocol))，摘要 \(ProxyDigestFormatter.truncated(result.digestV2))。",
            isError: false
        )
        loadedGroupsRevision = nil
        await refreshList(force: true)
        await refreshChains()
        return result
    }

    // MARK: Multi-Hop Chains & Residential Nodes (`chain.*`)

    func refreshChains() async {
        guard gatewayConnected, !loadingChains else { return }
        loadingChains = true
        defer { loadingChains = false }
        do {
            let raw = try await invoke("chain.list")
            let res = try ProxyDigestFormatter.decode(ChainListResultDTO.self, from: raw)
            chainConfigured = res.configured
            chainActiveNode = res.activeNode
            chainDigestV2 = res.digestV2
            chainNodes = res.nodes
        } catch is CancellationError {
            return
        } catch {
            // Gracefully ignore when older backend does not expose `chain.list`.
        }
    }

    func importChain(content: String, merge: Bool = true) async throws -> ChainImportResultDTO {
        let trimmed = content.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw ProxyRpcError(code: .invalidNode, message: "请输入 airlock:// / cm:// / vless:// / hysteria2:// / hy2:// / tuic:// / trojan:// / vmess:// / ss:// / socks5:// / http:// / https:// URI、ChainRouteConfig JSON 或 Mihomo/Clash YAML。")
        }
        guard trimmed.utf8.count <= Self.maxImportInputBytes else {
            throw ProxyRpcError(code: .frameTooLarge)
        }
        let raw = try await invoke("chain.import", payload: ["content": trimmed, "merge": merge])
        let res = try ProxyDigestFormatter.decode(ChainImportResultDTO.self, from: raw)
        chainConfigured = res.nodeCount > 0
        chainActiveNode = res.activeNode
        chainDigestV2 = res.digestV2
        chainNodes = res.nodes
        if !merge {
            lastMihomoSkipped = []
            lastMihomoChainCount = 0
        }
        setFeedback("已导入 \(res.nodeCount) 个节点/链路（摘要 \(ProxyDigestFormatter.truncated(res.digestV2))），明文凭据未留存。", isError: false)
        loadedGroupsRevision = nil
        await refreshList(force: true)
        return res
    }

    func importMihomoYaml(content: String, merge: Bool = true) async throws -> ChainImportMihomoResultDTO {
        let trimmed = content.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw ProxyRpcError(code: .invalidNode, message: "请输入包含 proxies: 的 Mihomo/Clash YAML 内容。")
        }
        guard trimmed.utf8.count <= Self.maxImportInputBytes else {
            throw ProxyRpcError(code: .frameTooLarge)
        }
        let raw = try await invoke("chain.import_mihomo_yaml", payload: ["content": trimmed, "merge": merge])
        let res = try ProxyDigestFormatter.decode(ChainImportMihomoResultDTO.self, from: raw)
        chainConfigured = res.nodeCount > 0
        chainActiveNode = res.activeNode
        chainDigestV2 = res.digestV2
        chainNodes = res.nodes
        lastMihomoSkipped = res.skipped
        lastMihomoChainCount = res.chainCount
        var msg = "已从 Mihomo YAML 导入 \(res.nodeCount) 个节点"
        if res.chainCount > 0 {
            msg += "（自动合成 \(res.chainCount) 条 dialer-proxy 链路）"
        }
        if res.skippedCount > 0 {
            msg += "，已跳过 \(res.skippedCount) 个不安全或暂不支持节点"
        }
        msg += "，摘要 \(ProxyDigestFormatter.truncated(res.digestV2))。"
        setFeedback(msg, isError: false)
        loadedGroupsRevision = nil
        await refreshList(force: true)
        return res
    }

    func deleteChain(name: String? = nil) async {
        guard busyAction == nil else { return }
        busyAction = "chain.delete"
        defer { busyAction = nil }
        do {
            var payload: [String: Any] = [:]
            if let name, !name.isEmpty { payload["name"] = name }
            let raw = try await invoke("chain.delete", payload: payload)
            let res = try ProxyDigestFormatter.decode(ChainDeleteResultDTO.self, from: raw)
            chainConfigured = res.remainingNodes > 0
            chainActiveNode = res.activeNode
            chainDigestV2 = res.digestV2
            if name == nil {
                lastMihomoSkipped = []
                lastMihomoChainCount = 0
            }
            setFeedback(name.map { "已删除节点/链路「\($0)」。" } ?? "已清空全部住宅节点与多跳链路。", isError: false)
            await refreshChains()
            loadedGroupsRevision = nil
            await refreshList(force: true)
        } catch {
            setFeedback("删除节点/链路失败：\(describeError(error))", isError: true)
        }
    }

    func probeChain(name: String, timeoutMs: UInt64 = 10_000) async {
        guard probingChainNode == nil else { return }
        probingChainNode = name
        defer { probingChainNode = nil }
        do {
            let raw = try await invoke("chain.probe", payload: ["name": name, "timeout_ms": timeoutMs])
            let res = try ProxyDigestFormatter.decode(ChainProbeResultDTO.self, from: raw)
            chainProbeResults[name] = res
            if res.ok {
                let rtt = res.rttMs.map { "\($0) ms" } ?? "—"
                let exit = [res.egressIp, res.egressCountry].compactMap { $0 }.joined(separator: " / ")
                setFeedback("链路「\(name)」探测成功（\(rtt)\(exit.isEmpty ? "" : " · 出口 \(exit)")）。", isError: false)
            } else {
                setFeedback("链路「\(name)」探测失败：\(res.error ?? "不可达")", isError: true)
            }
        } catch {
            setFeedback("探测链路「\(name)」失败：\(describeError(error))", isError: true)
        }
    }

    func refreshRollbackInfo() async {
        guard !loadingRollbackInfo else { return }
        loadingRollbackInfo = true
        defer { loadingRollbackInfo = false }
        do {
            let raw = try await invoke("proxy.rollback_info")
            rollbackInfo = try ProxyDigestFormatter.decode(ProxyRollbackInfo.self, from: raw)
        } catch {
            // Keep existing status.proxy.config fallback without clobbering user feedback.
        }
    }

    func rollback(snapshot: ProxySnapshotMetadata) async {
        guard busyAction == nil else { return }
        busyAction = "proxy.rollback"
        clearBanner()
        defer { busyAction = nil }
        do {
            let payload: [String: Any] = [
                "expected_generation": status.generation,
                "snapshot_id": snapshot.snapshotId,
                "expected_digest": snapshot.digestV2
            ]
            let raw = try await invoke("proxy.rollback", payload: payload)
            let result = try ProxyDigestFormatter.decode(ProxyRollbackResult.self, from: raw)
            syncStatusMetadata(
                generation: result.generation,
                groupsRevision: result.groupsRevision,
                builtinConfigured: true,
                entryGroup: result.snapshot.entryGroup.isEmpty ? nil : result.snapshot.entryGroup
            )
            var msg = "已回滚到快照 \(result.snapshot.snapshotId)（\(ProxyDigestFormatter.truncated(result.snapshot.digestV2))）。"
            if result.failoverReviewRequired {
                msg += " 自动切换组摘要已变化，请重新复核信任。"
            }
            setFeedback(msg, isError: false)
            loadedGroupsRevision = nil
            await refreshRollbackInfo()
            await refreshList(force: false)
        } catch is CancellationError {
            return
        } catch {
            setFeedback(describeError(error), isError: true)
        }
    }
}

// MARK: - Private Visual Helpers (Zero Symbol Clash with ConsoleView.swift)

private enum ProxyInk {
    static let teal = Color(red: 0.02, green: 0.51, blue: 0.45)
    static let mint = Color(red: 0.36, green: 0.95, blue: 0.77)

    static func accent(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? mint : Color(red: 0, green: 0.41, blue: 0.36)
    }
}

private enum ProxyLayout {
    static let contentWidth: CGFloat = 1040
    static let gutter: CGFloat = 34
    static let sectionGap: CGFloat = 36
}

private extension View {
    func proxyPageMargins() -> some View {
        frame(maxWidth: ProxyLayout.contentWidth, alignment: .leading)
            .padding(.horizontal, ProxyLayout.gutter)
            .padding(.top, 18)
            .padding(.bottom, 32)
            .frame(maxWidth: .infinity)
    }
}

private struct ProxySectionTitle: View {
    let title: String
    init(_ title: String) { self.title = title }
    var body: some View {
        Text(title)
            .font(.system(size: 16, weight: .semibold))
            .accessibilityAddTraits(.isHeader)
    }
}

private struct ProxyStatusIndicator: View {
    enum Tone { case ok, warning, muted }

    let label: String
    let tone: Tone
    @Environment(\.colorScheme) private var scheme

    private var symbol: String {
        switch tone {
        case .ok: return "checkmark.circle.fill"
        case .warning: return "exclamationmark.circle.fill"
        case .muted: return "circle.dotted"
        }
    }

    private var color: Color {
        switch tone {
        case .ok: return ProxyInk.accent(scheme)
        case .warning: return .orange
        case .muted: return .secondary
        }
    }

    var body: some View {
        Label(label, systemImage: symbol)
            .font(.system(size: 12, weight: .medium))
            .foregroundStyle(color)
    }
}

private struct ProxyKeyValueRow: View {
    let label: String
    let value: String
    var warning: Bool = false
    var monospaced: Bool = false

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 14) {
            Text(label)
                .foregroundStyle(.secondary)
                .frame(width: 96, alignment: .leading)
            Text(value)
                .font(monospaced ? .system(size: 13, design: .monospaced) : .system(size: 13))
                .foregroundColor(warning ? .orange : .primary)
                .monospacedDigit()
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
            Spacer(minLength: 0)
        }
        .font(.system(size: 13))
    }
}

// MARK: - ProxyPage (Exact 5 Flat Whitespace Sections, §10.1)

struct ProxyPage: View {
    @ObservedObject var store: ProxyStore
    @State private var showImportSheet = false

    init(store: ProxyStore) {
        self.store = store
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: ProxyLayout.sectionGap) {
                if let banner = store.bannerMessage, !banner.isEmpty {
                    HStack(alignment: .firstTextBaseline, spacing: 10) {
                        Image(systemName: store.bannerIsError ? "exclamationmark.triangle.fill" : "info.circle.fill")
                            .foregroundStyle(store.bannerIsError ? .orange : ProxyInk.teal)
                        Text(banner)
                            .font(.callout)
                            .foregroundStyle(store.bannerIsError ? .orange : .primary)
                            .fixedSize(horizontal: false, vertical: true)
                            .textSelection(.enabled)
                        Spacer(minLength: 8)
                        Button("关闭") { store.clearBanner() }
                            .buttonStyle(.plain)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                // 1. 模式与保护边界
                ProxyModeBoundarySection(store: store)

                // 2. 当前路径与放行证据
                ProxyRouteEvidenceSection(store: store)

                // 3. 代理节点与单节点测速
                ProxyNodesSection(store: store)

                // 4. 可信自动切换组
                ProxyFailoverSection(store: store)

                // 5. 内置本地配置与回滚
                ProxyConfigRollbackSection(store: store, onOpenImport: { showImportSheet = true })

                // 6. 住宅节点与多跳链式代理（chain.*）
                ProxyChainsSection(store: store)
            }
            .proxyPageMargins()
        }
        .onAppear { store.onPageAppear() }
        .onDisappear { store.onPageDisappear() }
        .sheet(isPresented: $showImportSheet) {
            ProxyImportSheet(store: store)
        }
    }
}

// MARK: - Section 1: 模式与保护边界

private struct ProxyModeBoundarySection: View {
    @ObservedObject var store: ProxyStore
    @State private var pendingModeSwitch: ProxyModeKind? = nil

    private var status: ProxyStatusSummary { store.status }
    private var isCmCoreActive: Bool { store.isCmCoreActive }
    private var isCmCoreConfigured: Bool { store.isCmCoreConfigured }

    private var modeBinding: Binding<ProxyModeKind> {
        Binding(
            get: { status.mode },
            set: { newMode in
                guard newMode != status.mode else { return }
                pendingModeSwitch = newMode
            }
        )
    }

    private var upstreamBadgeText: String {
        if isCmCoreActive {
            return "进程内直连（零 17893 监听）"
        }
        return "上游 127.0.0.1:\(String(status.upstreamPort))"
    }

    private var modeIndicatorLabel: String {
        if isCmCoreActive {
            return "Airlock 纯 Rust 安全内核"
        }
        return status.mode.shortTitle
    }

    private var builtinPickerLabel: String {
        if isCmCoreActive || isCmCoreConfigured || status.config.activeSnapshotId == nil {
            return "Airlock 纯 Rust 安全内核"
        }
        return "内置本地内核 · 应用专用（实验性）"
    }

    private var bootstrapSummaryText: String {
        if status.mode == .externalTun {
            return "由外部 Clash Verge 独立管理（本应用不修改 Clash Verge DNS 配置）"
        }
        if isCmCoreActive {
            return "由 Airlock 纯 Rust 安全内核经加密隧道远端解析目标域名（进程内直连，零 17893 监听）。"
        }
        if let policy = status.dnsBootstrapPolicy ?? status.config.activeBootstrapPolicy {
            return "\(policy.title) — \(policy.summary)"
        }
        return "尚未导入内置本地配置，导入时将显式确认引导 DNS 策略。"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .firstTextBaseline, spacing: 12) {
                ProxySectionTitle("模式与保护边界")
                Spacer()
                Text(upstreamBadgeText)
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.secondary)
                ProxyStatusIndicator(
                    label: modeIndicatorLabel,
                    tone: status.mode == .builtinAppOnly ? .warning : .ok
                )
            }

            HStack(alignment: .center, spacing: 14) {
                Picker("代理模式", selection: modeBinding) {
                    Text("外部 Clash Verge · TUN（默认）").tag(ProxyModeKind.externalTun)
                    Text(builtinPickerLabel).tag(ProxyModeKind.builtinAppOnly)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(maxWidth: 520)
                .disabled(!store.gatewayConnected || store.busyAction != nil)

                if store.busyAction == "proxy.set_mode" {
                    ProgressView().controlSize(.small)
                }
                Spacer(minLength: 0)
            }

            VStack(alignment: .leading, spacing: 8) {
                ProxyKeyValueRow(
                    label: "当前边界",
                    value: status.effectiveBoundaryNote,
                    warning: status.mode == .builtinAppOnly
                )

                if status.mode == .builtinAppOnly {
                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.orange)
                            .font(.caption)
                        if isCmCoreActive {
                            Text("保护边界说明：Airlock 纯 Rust 安全内核采用进程内直连（零 17893 监听），仅接管受保护应用进程发起的直接 TCP/UDP 流量（未启用系统 TUN）。受 macOS 架构限制，系统级 mDNSResponder（系统 DNS 守护进程）、trustd 证书校验及 ICMP 侧信道不受单进程隔离拦截。\(status.dnsCaptureVerified ? "本机已完成抓包边界核验。" : "请勿将其视作全机 TUN 替代。")")
                                .font(.callout)
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        } else {
                            Text("实验性边界披露：内置本地内核模式未启用系统 TUN，仅拦截受保护应用进程的直接 TCP/UDP，不拦截 macOS 系统级 mDNSResponder、trustd 证书校验及 ICMP 流量。\(status.dnsCaptureVerified ? "本机已完成抓包边界核验。" : "请勿将其视作全机 TUN 替代。")")
                                .font(.callout)
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                } else {
                    Text("若切换为「Airlock 纯 Rust 安全内核」（应用专用），将采用进程内直连（零 17893 监听）且不启用系统 TUN，不影响宿主机其他应用路由；受 macOS 架构限制，不拦截系统 mDNSResponder / trustd / ICMP 侧信道。")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                ProxyKeyValueRow(label: "引导 DNS", value: bootstrapSummaryText)

                if status.mode == .externalTun && (!status.builtinAvailable || !status.builtinConfigured) {
                    let note: String = {
                        if !status.builtinAvailable {
                            return "当前应用包未检测到可用的内置代理核心；切换内置模式前需安装完整签名版本。"
                        }
                        return "尚未导入内置节点配置；如需启用「Airlock 纯 Rust 安全内核」，请先在下方「内置内核配置与回滚」导入 airlock://、cm://、client-profile.json 或本地 YAML 配置。"
                    }()
                    Text(note)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        .confirmationDialog(
            pendingModeSwitch == .builtinAppOnly
                ? (isCmCoreConfigured || status.config.activeSnapshotId == nil
                   ? "切换到 Airlock 纯 Rust 安全内核？"
                   : "切换到内置本地内核 · 应用专用（实验性）？")
                : "切换回外部 Clash Verge · TUN（默认）？",
            isPresented: Binding(
                get: { pendingModeSwitch != nil },
                set: { if !$0 { pendingModeSwitch = nil } }
            ),
            titleVisibility: .visible
        ) {
            if let target = pendingModeSwitch {
                if target == .builtinAppOnly {
                    Button("了解边界并切换") {
                        pendingModeSwitch = nil
                        Task { await store.setMode(.builtinAppOnly, acknowledgeExperimental: true) }
                    }
                    .disabled(!status.builtinAvailable || !status.builtinConfigured)
                } else {
                    Button("确认切换到外部 TUN") {
                        pendingModeSwitch = nil
                        Task { await store.setMode(.externalTun, acknowledgeExperimental: false) }
                    }
                }
            }
            Button("取消", role: .cancel) { pendingModeSwitch = nil }
        } message: {
            if pendingModeSwitch == .builtinAppOnly {
                if !status.builtinAvailable {
                    Text("当前未检测到可用的内置代理核心，无法切换到内置模式。")
                } else if !status.builtinConfigured {
                    Text("尚未导入已验证的内置节点配置，请先在下方「内置内核配置与回滚」导入 Airlock 内核配置（airlock:// / cm:// / client-profile.json）或本地 YAML 配置。")
                } else if isCmCoreConfigured {
                    Text("切换会立即阻断受保护应用现有连接，改由 Airlock 纯 Rust 安全内核进程内直连（零 17893 监听），重新核验后才放行（不会自动解除手动断网）。内置模式未启用系统 TUN，不拦截 macOS mDNSResponder、trustd 与 ICMP 侧信道。")
                } else {
                    Text("切换会立即阻断受保护应用现有连接，重新核验后才放行（不会自动解除手动断网）。内置模式未启用系统 TUN，不拦截 macOS mDNSResponder、trustd 与 ICMP 侧信道。")
                }
            } else {
                if isCmCoreActive {
                    Text("切换会先阻断当前受保护应用连接并切出「Airlock 纯 Rust 安全内核」，再由外部 Clash Verge（127.0.0.1:7893）与系统 TUN 重新核验。不会自动解除手动断网。")
                } else {
                    Text("切换会先阻断当前受保护应用连接并停止内置代理内核，再由外部 Clash Verge（127.0.0.1:7893）与系统 TUN 重新核验。不会自动解除手动断网。")
                }
            }
        }
    }
}

// MARK: - Section 2: 当前路径与放行证据

private struct ProxyRouteEvidenceSection: View {
    @ObservedObject var store: ProxyStore

    private var status: ProxyStatusSummary { store.status }

    private var admissionTone: ProxyStatusIndicator.Tone {
        if store.manualBlocked { return .warning }
        return store.gatewayReady ? .ok : .warning
    }

    private var admissionLabel: String {
        if !store.gatewayConnected { return "未连接网关" }
        if store.manualBlocked { return "已手动断网" }
        return store.gatewayReady ? "已放行" : "已阻断"
    }

    private var pathDisplay: String {
        let entry = status.entryGroup?.isEmpty == false ? status.entryGroup! : nil
        let leaf = status.activeLeaf?.isEmpty == false ? status.activeLeaf! : nil
        switch (entry, leaf) {
        case let (e?, l?): return "\(e)  →  \(l)"
        case let (e?, nil): return "\(e)  →  待解析叶子节点"
        case let (nil, l?): return l
        case (nil, nil): return "等待确认路径"
        }
    }

    private var protocolDisplay: String {
        guard let proto = status.activeProtocol, !proto.isEmpty else { return "—" }
        return proto.uppercased()
    }

    private var backupDisplay: String {
        status.displayBackupSummary(primaryAvailable: store.primaryNodeAvailable)
    }

    private var showBlockedBreakdown: Bool {
        !store.gatewayReady || store.manualBlocked || status.blockReason != nil || !status.pendingChecks.isEmpty
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .firstTextBaseline, spacing: 12) {
                ProxySectionTitle("当前路径与放行证据")
                Spacer()
                Text("代次 #\(String(status.generation))")
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.secondary)
                ProxyStatusIndicator(label: admissionLabel, tone: admissionTone)
            }

            VStack(alignment: .leading, spacing: 8) {
                ProxyKeyValueRow(label: "入口与节点", value: pathDisplay)
                ProxyKeyValueRow(label: "协议与切换", value: "\(protocolDisplay)    ·    \(status.selectionMode.title)")
                ProxyKeyValueRow(
                    label: "备用摘要",
                    value: backupDisplay,
                    warning: !store.primaryNodeAvailable && status.backupHealthyCount == 0
                )
            }

            // 4 live remaining lease countdowns (tick smoothly only while any lease is active)
            if status.leases.hasAnyActive {
                TimelineView(.periodic(from: .now, by: 0.25)) { context in
                    let elapsed = max(0, context.date.timeIntervalSince(store.statusUpdatedAt))
                    let elapsedMs = UInt64(elapsed * 1000.0)
                    leaseStrip(
                        tunRem: status.leases.remainingMs(from: status.leases.tunRemainingMs, elapsedMs: elapsedMs),
                        vpnRem: status.leases.remainingMs(from: status.leases.vpnRemainingMs, elapsedMs: elapsedMs),
                        proxyRem: status.leases.remainingMs(from: status.leases.proxyRemainingMs, elapsedMs: elapsedMs),
                        auditRem: status.leases.remainingMs(from: status.leases.auditRemainingMs, elapsedMs: elapsedMs)
                    )
                }
            } else {
                leaseStrip(tunRem: 0, vpnRem: 0, proxyRem: 0, auditRem: 0)
            }

            if showBlockedBreakdown {
                Divider()
                VStack(alignment: .leading, spacing: 8) {
                    ProxyKeyValueRow(
                        label: "阻断原因",
                        value: store.manualBlocked
                            ? "已手动断网，需手动恢复并通过全部必检后才能放行。"
                            : (status.blockReason ?? "等待全部隔离与出口核验通过"),
                        warning: true
                    )

                    if !status.pendingChecks.isEmpty {
                        HStack(alignment: .top, spacing: 14) {
                            Text("恢复前还需通过")
                                .foregroundStyle(.secondary)
                                .frame(width: 96, alignment: .leading)
                            VStack(alignment: .leading, spacing: 4) {
                                ForEach(status.pendingChecks, id: \.self) { check in
                                    HStack(alignment: .firstTextBaseline, spacing: 6) {
                                        Image(systemName: "circle.dotted")
                                            .font(.caption2)
                                            .foregroundStyle(.orange)
                                        Text(check)
                                            .fixedSize(horizontal: false, vertical: true)
                                    }
                                }
                            }
                            Spacer(minLength: 0)
                        }
                        .font(.system(size: 13))
                    }
                }
            }
        }
    }

    private func leaseStrip(tunRem: UInt64, vpnRem: UInt64, proxyRem: UInt64, auditRem: UInt64) -> some View {
        HStack(spacing: 0) {
            leaseMetric(
                title: status.mode == .builtinAppOnly ? "隔离租约" : "TUN 租约",
                remainingMs: tunRem,
                icon: "network"
            )
            leaseMetric(title: "VPN 与出口", remainingMs: vpnRem, icon: "globe")
            leaseMetric(title: "代理探测", remainingMs: proxyRem, icon: "waveform.path.ecg")
            leaseMetric(title: "审计与防火墙", remainingMs: auditRem, icon: "lock.shield")
        }
        .padding(.top, 4)
    }

    private func leaseMetric(title: String, remainingMs: UInt64, icon: String) -> some View {
        let expired = remainingMs == 0
        return VStack(alignment: .leading, spacing: 4) {
            Label(title, systemImage: icon)
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
            Text(ProxyLeaseStatus.formatCountdown(remainingMs))
                .font(.system(size: 19, weight: .semibold, design: .rounded))
                .monospacedDigit()
                .foregroundStyle(expired ? Color.orange : Color.primary)
                .lineLimit(1)
                .minimumScaleFactor(0.8)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

// MARK: - Protocol Badge Helper

private struct ProxyProtocolBadge: View {
    let label: String
    @Environment(\.colorScheme) private var scheme

    private var upper: String { label.uppercased() }

    private var isModernHighlighted: Bool {
        upper.contains("REALITY")
            || upper.contains("HY2")
            || upper.contains("HYSTERIA2")
            || upper.contains("TUIC")
            || upper.contains("VISION")
            || upper.contains("CM-TUNNEL")
            || upper.contains("AIRLOCK")
    }

    var body: some View {
        Text(upper)
            .font(.system(size: 10, weight: isModernHighlighted ? .semibold : .medium, design: .monospaced))
            .foregroundStyle(isModernHighlighted ? ProxyInk.accent(scheme) : .secondary)
            .padding(.horizontal, isModernHighlighted ? 6 : 5)
            .padding(.vertical, 1)
            .background(
                (isModernHighlighted ? ProxyInk.teal.opacity(0.14) : Color.secondary.opacity(0.10)),
                in: Capsule()
            )
    }
}

// MARK: - Section 3: 代理节点与单节点测速

private struct ProxyNodesSection: View {
    @ObservedObject var store: ProxyStore
    @Environment(\.colorScheme) private var scheme
    @State private var selectedGroupName: String = ""
    @State private var searchQuery: String = ""

    private var activeGroup: ProxyGroupView? {
        if let chosen = store.groups.first(where: { $0.name == selectedGroupName }) {
            return chosen
        }
        if let entry = store.listEntryGroup ?? store.status.entryGroup,
           let matched = store.groups.first(where: { $0.name == entry }) {
            return matched
        }
        return store.groups.first
    }

    private var groupPickerBinding: Binding<String> {
        Binding(
            get: { activeGroup?.name ?? "" },
            set: { selectedGroupName = $0 }
        )
    }

    private var isReadOnly: Bool {
        guard let group = activeGroup else { return !store.listEditable }
        return !store.listEditable || !group.selectable
    }

    private var readOnlyExplanation: String {
        if let reason = store.listReadonlyReason, !reason.isEmpty {
            return reason
        }
        if store.status.failover.state == .sharedReadOnly {
            return "当前外部代理组与宿主机其他规则共享，已锁定只读，仅展示节点状态，不可在此切换。"
        }
        if let group = activeGroup, !group.selectable {
            return "代理组「\(group.name)」（\(group.type)）为只读组，不支持直接手动切换成员。"
        }
        return "当前模式或控制器状态下节点列表仅支持只读查看。"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .center, spacing: 12) {
                ProxySectionTitle("代理节点与单节点测速")
                Spacer()
                if store.groups.count > 1 {
                    Picker("代理组", selection: groupPickerBinding) {
                        ForEach(store.groups) { group in
                            Text("\(group.name) (\(group.members.count))").tag(group.name)
                        }
                    }
                    .labelsHidden()
                    .frame(maxWidth: 240)
                }
                if store.loadingList {
                    ProgressView().controlSize(.small)
                }
                Button("刷新节点") {
                    Task { await store.refreshList(force: true) }
                }
                .controlSize(.small)
                .disabled(!store.gatewayConnected || store.loadingList)
            }

            Text("仅展示脱敏后的节点名、协议与 IP/域名提示（绝不展示凭据）。单节点测速使用服务端固定检测地址，3 秒冷却且同时 1 路，结果仅作参考，不授予或延长放行租约。")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            if isReadOnly && !store.groups.isEmpty {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Image(systemName: "lock.fill")
                        .font(.caption)
                        .foregroundStyle(.orange)
                    Text(readOnlyExplanation)
                        .font(.callout)
                        .foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            if let group = activeGroup, !group.members.isEmpty {
                let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                let filtered = q.isEmpty
                    ? group.members
                    : group.members.filter { m in
                        m.name.lowercased().contains(q)
                            || m.type.lowercased().contains(q)
                            || (m.serverHint?.lowercased().contains(q) ?? false)
                    }
                if group.members.count > 5 {
                    HStack(spacing: 8) {
                        Image(systemName: "magnifyingglass")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        TextField("搜索节点名、协议或服务器…", text: $searchQuery)
                            .textFieldStyle(.plain)
                            .font(.system(size: 12))
                        if !searchQuery.isEmpty {
                            Button {
                                searchQuery = ""
                            } label: {
                                Image(systemName: "xmark.circle.fill")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            .buttonStyle(.plain)
                        }
                        Text("显示 \(filtered.count) / \(group.members.count)")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .monospacedDigit()
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                }
                if filtered.isEmpty {
                    Text("没有匹配「\(searchQuery.trimmingCharacters(in: .whitespacesAndNewlines))」的节点。")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .padding(.vertical, 6)
                } else {
                    VStack(spacing: 0) {
                        ForEach(Array(filtered.enumerated()), id: \.element.id) { index, member in
                            if index > 0 { Divider() }
                            memberRow(member, in: group)
                        }
                    }
                }
            } else if store.loadingList {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("正在按需拉取节点列表…")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                .padding(.vertical, 8)
            } else {
                Text(store.status.mode == .builtinAppOnly && !store.status.builtinConfigured
                     ? "尚未导入内置本地配置，导入并提交后将在此显示节点列表。"
                     : "暂无可显示的代理节点，请确认代理控制器已运行后点击「刷新节点」。")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 6)
            }
        }
        .onChange(of: store.groups) { newGroups in
            if !newGroups.contains(where: { $0.name == selectedGroupName }) {
                selectedGroupName = store.listEntryGroup ?? store.status.entryGroup ?? newGroups.first?.name ?? ""
            }
        }
    }

    private func memberRow(_ member: ProxyMemberView, in group: ProxyGroupView) -> some View {
        let isSelected = (group.current == member.name)
        let isProbingThis = (store.probingNode == member.name)
        let selectDisabled = isSelected || isReadOnly || store.busyAction != nil || !store.gatewayConnected

        return HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 7) {
                    if isSelected {
                        Circle()
                            .fill(ProxyInk.teal)
                            .frame(width: 6, height: 6)
                    }
                    Text(member.name)
                        .font(.system(size: 14, weight: isSelected ? .semibold : .medium))
                        .lineLimit(1)
                    if !member.type.isEmpty {
                        ProxyProtocolBadge(label: member.type)
                    }
                    if member.tls == true {
                        Text("TLS")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundStyle(ProxyInk.accent(scheme))
                    }
                }

                HStack(spacing: 8) {
                    if !member.isLeaf {
                        Text("代理组")
                    } else if let hint = member.serverHint, !hint.isEmpty {
                        if let hostKind = member.hostKindLabel {
                            Text("\(hostKind) · \(hint)")
                        } else {
                            Text(hint)
                        }
                    } else {
                        Text("外部控制器节点")
                    }
                }
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
                .monospacedDigit()
                .lineLimit(1)
            }

            Spacer(minLength: 8)

            if member.isLeaf {
                probeStatusBadge(member.probe, probing: isProbingThis)
                    .frame(minWidth: 68, alignment: .trailing)

                probeButton(for: member)
            }

            if isSelected {
                Label("已选", systemImage: "checkmark")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(ProxyInk.accent(scheme))
                    .frame(minWidth: 56, alignment: .center)
            } else {
                Button("切换") {
                    Task { await store.selectNode(group: group.name, node: member.name) }
                }
                .controlSize(.small)
                .disabled(selectDisabled)
                .frame(minWidth: 56)
            }
        }
        .padding(.vertical, 9)
    }

    @ViewBuilder
    private func probeButton(for member: ProxyMemberView) -> some View {
        let baseDisabled = !member.isLeaf || store.probingNode != nil
            || !store.gatewayConnected || !store.status.controllerOK
        if let until = store.probeCooldownUntil[member.name], until > Date() {
            TimelineView(.periodic(from: .now, by: 0.25)) { context in
                let remain = store.cooldownRemainingSeconds(for: member.name, at: context.date)
                Button(remain > 0 ? "冷却 \(remain)s" : "测速") {
                    Task { await store.probeDelay(node: member.name) }
                }
                .controlSize(.small)
                .disabled(baseDisabled || remain > 0)
                .frame(minWidth: 64)
            }
        } else {
            Button("测速") {
                Task { await store.probeDelay(node: member.name) }
            }
            .controlSize(.small)
            .disabled(baseDisabled)
            .frame(minWidth: 64)
        }
    }

    @ViewBuilder
    private func probeStatusBadge(_ probe: ProxyNodeProbeView, probing: Bool) -> some View {
        if probing {
            HStack(spacing: 4) {
                ProgressView().controlSize(.mini)
                Text("测速中")
            }
            .font(.caption)
            .foregroundStyle(.secondary)
        } else if let ms = probe.delayMs {
            Text("\(ms) ms")
                .font(.system(size: 12, weight: .medium, design: .rounded))
                .monospacedDigit()
                .foregroundStyle(ms < 400 ? ProxyInk.accent(scheme) : (ms < 1000 ? .primary : .orange))
        } else if ["未响应", "timeout", "failed", "error"].contains(probe.state.lowercased()) || probe.state == "未响应" {
            Text("未响应")
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(.orange)
        } else {
            Text("待测")
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
        }
    }
}

// MARK: - Section 4: 可信自动切换组

private struct ProxyFailoverSection: View {
    @ObservedObject var store: ProxyStore
    @State private var confirmTrustDigest: String? = nil
    @State private var confirmRevoke = false

    private var failover: ProxyFailoverView { store.status.failover }

    private var stateTone: ProxyStatusIndicator.Tone {
        switch failover.state {
        case .trusted: return .ok
        case .changedPendingReview: return .warning
        case .unenrolled, .sharedReadOnly, .unavailable: return .muted
        }
    }

    private var memberSequenceText: String {
        guard !failover.members.isEmpty else { return "—" }
        return failover.members.enumerated()
            .map { "\($0.offset + 1). \($0.element)" }
            .joined(separator: "   →   ")
    }

    private var cooldownSummary: String {
        if failover.rechecking {
            return "正在复查备用池可用性…"
        }
        var parts: [String] = []
        if failover.nextRecheckInMs > 0 {
            let secs = Int((Double(failover.nextRecheckInMs) / 1000.0).rounded(.up))
            parts.append("备用池复查冷却剩余 \(secs) 秒")
        }
        if let ts = failover.lastRecheckTs, ts > 0 {
            parts.append("上次复查 \(ProxyDigestFormatter.timestamp(ts))")
        }
        if !failover.note.isEmpty {
            parts.append(failover.note)
        }
        return parts.isEmpty ? "无异常说明" : parts.joined(separator: "  ·  ")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .firstTextBaseline, spacing: 12) {
                ProxySectionTitle("可信自动切换组")
                Spacer()
                ProxyStatusIndicator(label: failover.state.label, tone: stateTone)
            }

            VStack(alignment: .leading, spacing: 8) {
                if let group = failover.group, !group.isEmpty {
                    let display = (failover.fallbackGroup.map { !$0.isEmpty && $0 != group ? "\(group)  →  \($0)" : group }) ?? group
                    ProxyKeyValueRow(label: "自动切换组", value: display)
                } else {
                    ProxyKeyValueRow(label: "自动切换组", value: "未检测到隔离的自动切换组")
                }

                ProxyKeyValueRow(label: "成员序列", value: memberSequenceText)
                ProxyKeyValueRow(
                    label: "固定检测地址",
                    value: (failover.testURL?.isEmpty == false) ? failover.testURL! : "—",
                    monospaced: true
                )
                ProxyKeyValueRow(
                    label: "当前摘要 V2",
                    value: ProxyDigestFormatter.truncated(failover.digestV2),
                    warning: failover.state == .changedPendingReview,
                    monospaced: true
                )
                .help(failover.digestV2 ?? "暂无 Config Digest V2")

                if let enrolled = failover.enrolledDigestV2, !enrolled.isEmpty, enrolled != failover.digestV2 {
                    ProxyKeyValueRow(
                        label: "已登记摘要",
                        value: ProxyDigestFormatter.truncated(enrolled),
                        warning: true,
                        monospaced: true
                    )
                    .help(enrolled)
                }

                ProxyKeyValueRow(label: "路由与冷却", value: cooldownSummary)
            }

            HStack(spacing: 12) {
                if failover.state == .sharedReadOnly {
                    Text("外部代理组处于共享只读模式，不登记自动切换信任。")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                } else {
                    if failover.canTrust, let digest = failover.digestV2 {
                        Button("确认并信任当前自动组…") {
                            confirmTrustDigest = digest
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(!store.gatewayConnected || store.busyAction != nil)
                    }
                    if failover.canRevoke {
                        Button("撤销信任…", role: .destructive) {
                            confirmRevoke = true
                        }
                        .disabled(!store.gatewayConnected || store.busyAction != nil)
                    }
                    if !failover.canTrust && !failover.canRevoke {
                        Text("检测到合法隔离的 fallback 自动组后，可在此登记并锁定 Config Digest V2。")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer(minLength: 0)
            }
        }
        .confirmationDialog(
            "确认并信任当前自动切换组？",
            isPresented: Binding(
                get: { confirmTrustDigest != nil },
                set: { if !$0 { confirmTrustDigest = nil } }
            ),
            titleVisibility: .visible
        ) {
            if let pinnedDigest = confirmTrustDigest {
                Button("确认并信任") {
                    confirmTrustDigest = nil
                    Task { await store.trustFailover(expectedDigest: pinnedDigest) }
                }
            }
            Button("取消", role: .cancel) { confirmTrustDigest = nil }
        } message: {
            Text("将为当前模式写入隔离的 V2 信任 Pin。\n成员顺序：\(memberSequenceText)\n检测地址：\(failover.testURL ?? "—")\nConfig Digest V2：\(ProxyDigestFormatter.truncated(confirmTrustDigest))")
        }
        .confirmationDialog(
            "撤销自动切换组信任？",
            isPresented: $confirmRevoke,
            titleVisibility: .visible
        ) {
            Button("撤销信任", role: .destructive) {
                Task { await store.revokeFailoverTrust() }
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("将删除当前模式的 V2 信任 Pin，自动切换组会回到「未登记」状态，直至您再次显式确认。")
        }
    }
}

// MARK: - Section 5: 内置本地配置与回滚

private struct ProxyConfigRollbackSection: View {
    @ObservedObject var store: ProxyStore
    let onOpenImport: () -> Void
    @State private var confirmRollbackSnapshot: ProxySnapshotMetadata? = nil
    @State private var showCmCoreImportSheet: Bool = false

    private var activeSnapshot: ProxySnapshotMetadata? {
        store.rollbackInfo.active ?? store.status.config.activeSnapshot
    }

    private var previousSnapshot: ProxySnapshotMetadata? {
        store.rollbackInfo.previous ?? store.status.config.previousSnapshot
    }

    private var canRollback: Bool {
        (store.rollbackInfo.rollbackAvailable || store.status.config.rollbackAvailable)
            && previousSnapshot != nil
            && store.gatewayConnected
            && store.busyAction == nil
    }

    private var cmCoreSummaryText: String {
        let group = store.cmCoreGroup
        let count = group?.members.count ?? store.cmCoreLastImport?.nodeCount ?? 0
        let activeNode = group?.current ?? store.status.activeLeaf ?? store.cmCoreLastImport?.activeNode
        let proto = store.status.activeProtocol ?? store.cmCoreLastImport?.activeProtocol
        var parts: [String] = []
        if count > 0 { parts.append("\(count) 个节点") }
        if let activeNode, !activeNode.isEmpty { parts.append("当前节点 \(activeNode)") }
        if let proto, !proto.isEmpty { parts.append(proto.uppercased()) }
        return parts.isEmpty ? "已导入自研内核配置" : parts.joined(separator: "    ·    ")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .center, spacing: 12) {
                ProxySectionTitle("内置内核配置与回滚")
                Spacer()
                Button("导入 Airlock 配置 / 订阅 YAML…") {
                    showCmCoreImportSheet = true
                }
                .buttonStyle(.borderedProminent)
                .disabled(!store.gatewayConnected || store.busyAction != nil)

                Button("导入 YAML…") {
                    onOpenImport()
                }
                .disabled(!store.gatewayConnected || store.busyAction != nil)

                Button("回滚配置…") {
                    if let prev = previousSnapshot {
                        confirmRollbackSnapshot = prev
                    }
                }
                .disabled(!canRollback)
            }

            VStack(alignment: .leading, spacing: 10) {
                if store.isCmCoreActive || (store.isCmCoreConfigured && activeSnapshot == nil) {
                    VStack(alignment: .leading, spacing: 6) {
                        ProxyKeyValueRow(
                            label: "当前内核",
                            value: "Airlock 纯 Rust 安全内核    ·    进程内直连（零 17893 监听）"
                        )
                        ProxyKeyValueRow(
                            label: "节点配置",
                            value: cmCoreSummaryText
                        )
                        if let digest = store.cmCoreLastImport?.digestV2, !digest.isEmpty {
                            ProxyKeyValueRow(
                                label: "配置摘要 V2",
                                value: ProxyDigestFormatter.truncated(digest),
                                monospaced: true
                            )
                            .help(digest)
                        }
                        ProxyKeyValueRow(
                            label: "隔离边界",
                            value: "仅接管受保护应用直接 TCP/UDP 流量，不监听本地 17893 端口，不拦截 macOS mDNSResponder / trustd / ICMP。"
                        )
                    }
                    if activeSnapshot != nil || previousSnapshot != nil {
                        Divider()
                    }
                }

                if !(store.isCmCoreActive || (store.isCmCoreConfigured && activeSnapshot == nil)) || activeSnapshot != nil {
                    snapshotBlock(
                        title: "当前快照",
                        snapshot: activeSnapshot,
                        emptyText: "尚未导入内置本地配置。点击「导入 Airlock 配置 / 订阅 YAML…」可直接启用 Airlock 纯 Rust 安全内核（进程内直连，零 17893 监听），或点击「导入 YAML…」导入离线配置。"
                    )
                    Divider()
                    snapshotBlock(
                        title: "上一份快照",
                        snapshot: previousSnapshot,
                        emptyText: "暂无可回滚的上一份快照（首次提交 YAML 快照后，下次覆盖导入会自动保留一份回滚备份）。"
                    )
                } else if previousSnapshot != nil {
                    snapshotBlock(
                        title: "上一份快照",
                        snapshot: previousSnapshot,
                        emptyText: "暂无可回滚的上一份快照。"
                    )
                }
            }
        }
        .confirmationDialog(
            "回滚到上一份已验证配置？",
            isPresented: Binding(
                get: { confirmRollbackSnapshot != nil },
                set: { if !$0 { confirmRollbackSnapshot = nil } }
            ),
            titleVisibility: .visible
        ) {
            if let target = confirmRollbackSnapshot {
                Button("确认回滚") {
                    confirmRollbackSnapshot = nil
                    Task { await store.rollback(snapshot: target) }
                }
            }
            Button("取消", role: .cancel) { confirmRollbackSnapshot = nil }
        } message: {
            if let target = confirmRollbackSnapshot {
                Text("目标快照：\(target.snapshotId)\n创建时间：\(ProxyDigestFormatter.timestamp(target.createdAt))\n节点与入口：\(target.nodeCount) 个节点 · \(target.entryGroup)\n引导 DNS：\(target.bootstrapPolicy.title)\n摘要 V2：\(ProxyDigestFormatter.truncated(target.digestV2))\n\n回滚会先阻断内置模式现有连接并重载内核，绝不恢复历史放行状态；如自动组摘要变更需重新复核。")
            }
        }
        .sheet(isPresented: $showCmCoreImportSheet) {
            ProxyCmCoreImportSheet(store: store)
        }
    }

    @ViewBuilder
    private func snapshotBlock(title: String, snapshot: ProxySnapshotMetadata?, emptyText: String) -> some View {
        if let snap = snapshot {
            VStack(alignment: .leading, spacing: 6) {
                ProxyKeyValueRow(
                    label: title,
                    value: "\(snap.snapshotId)    ·    \(snap.nodeCount) 个节点    ·    入口 \(snap.entryGroup)"
                )
                ProxyKeyValueRow(
                    label: "摘要与时间",
                    value: "\(ProxyDigestFormatter.truncated(snap.digestV2))    ·    \(ProxyDigestFormatter.timestamp(snap.createdAt))",
                    monospaced: true
                )
                .help(snap.digestV2)
                ProxyKeyValueRow(label: "引导 DNS", value: snap.bootstrapPolicy.title)
            }
        } else {
            ProxyKeyValueRow(label: title, value: emptyText)
        }
    }
}

// MARK: - ProxyCmCoreImportSheet (Ephemeral Secret Input Scrubbed on Dismiss)

struct ProxyCmCoreImportSheet: View {
    @ObservedObject var store: ProxyStore
    @Environment(\.dismiss) private var dismiss

    @State private var inputText: String = ""
    @State private var busy: Bool = false
    @State private var errorText: String? = nil

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("导入自研纯 Rust Airlock 内核节点（全主流协议原生支持）")
                .font(.system(size: 16, weight: .semibold))
            Text("支持 `client-profile.json`、`airlock://`、`cm://`、`vless://`（TLS·REALITY·WS·gRPC·H2·Vision）、`hysteria2://`/`hy2://`、`tuic://`、`trojan://`（TCP·WS·gRPC）、`vmess://`（AEAD+TLS）、`ss://`（AEAD）及 Mihomo `.yaml`（支持全协议嵌套多跳 `dialer-proxy`）。严格拒绝 `skip-cert-verify: true`、`insecure=1`、明文与弱加密。如需合并导入或查看 Mihomo YAML 跳过节点明细，请使用下方「住宅节点与多跳链式代理」卡片。关闭即清空明文。")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            TextEditor(text: $inputText)
                .font(.system(size: 12, design: .monospaced))
                .frame(minHeight: 160)
                .overlay(RoundedRectangle(cornerRadius: 6).stroke(Color.secondary.opacity(0.3)))
            if let err = errorText, !err.isEmpty {
                Text(err)
                    .font(.callout)
                    .foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Button("从文件读取 JSON / YAML…") {
                    chooseCmCoreFile()
                }
                .disabled(busy)
                Spacer()
                Button("取消", role: .cancel) {
                    scrub()
                    dismiss()
                }
                .disabled(busy)
                Button(busy ? "导入中…" : "导入并启用") {
                    submit()
                }
                .buttonStyle(.borderedProminent)
                .disabled(busy || inputText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(22)
        .frame(width: 560)
        .onDisappear {
            scrub()
        }
    }

    private func scrub() {
        inputText = ""
        errorText = nil
    }

    private func chooseCmCoreFile() {
        let panel = NSOpenPanel()
        panel.title = "选择 Airlock 内核配置（JSON / YAML / 文本）"
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        var types: [UTType] = [.json, .plainText]
        if let yamlType = UTType(filenameExtension: "yaml") { types.append(yamlType) }
        if let ymlType = UTType(filenameExtension: "yml") { types.append(ymlType) }
        panel.allowedContentTypes = types

        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let values = try url.resourceValues(forKeys: [.fileSizeKey, .isRegularFileKey])
            guard values.isRegularFile == true else {
                errorText = "只能选择常规本地文件，不支持目录或特殊文件。"
                return
            }
            if let size = values.fileSize, size > ProxyStore.maxImportInputBytes {
                errorText = ProxyRpcErrorCode.frameTooLarge.defaultMessage
                return
            }
            let handle = try FileHandle(forReadingFrom: url)
            defer { try? handle.close() }
            let data = try handle.read(upToCount: ProxyStore.maxImportInputBytes + 1) ?? Data()
            guard data.count <= ProxyStore.maxImportInputBytes else {
                errorText = ProxyRpcErrorCode.frameTooLarge.defaultMessage
                return
            }
            guard let str = String(data: data, encoding: .utf8) else {
                errorText = "所选文件不是有效的 UTF-8 文本，无法解析。"
                return
            }
            inputText = str
            errorText = nil
        } catch {
            errorText = "无法读取所选文件：\(error.localizedDescription)"
        }
    }

    private func submit() {
        busy = true
        errorText = nil
        let text = inputText
        inputText = ""
        Task {
            do {
                _ = try await store.importCmCore(content: text)
                scrub()
                busy = false
                dismiss()
            } catch {
                errorText = ProxyRpcError.from(error).localizedDescription
                busy = false
            }
        }
    }
}

// MARK: - ProxyImportSheet (Strictly 2 Offline Tabs, Two-Step Preview -> Commit, ZERO 0.8 Features)

struct ProxyImportSheet: View {
    private enum OfflineTab: String, CaseIterable, Identifiable {
        case localYaml = "本地 YAML 文件"
        case nodeUris = "粘贴节点链接"
        var id: String { rawValue }
    }

    private enum BootstrapTier: String, CaseIterable, Identifiable {
        case tier1IpOnly = "纯 IP 零引导 DNS（推荐）"
        case tier2Explicit = "显式 IP DoH/DoT（域名节点）"
        var id: String { rawValue }
    }

    @ObservedObject var store: ProxyStore
    var onCommitted: ((ProxyImportCommitResult) -> Void)? = nil
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var scheme

    // Step 1 offline input state (ephemeral, cleared on dismiss/cancel/commit)
    @State private var selectedTab: OfflineTab = .localYaml
    @State private var yamlSourceIsVergeOneShot = false
    @State private var selectedFileName: String = ""
    @State private var selectedFileBytes: Int = 0
    @State private var selectedFileData: Data? = nil
    @State private var pastedNodeLinks: String = ""

    // Two-tier bootstrap DNS selection (§6.3)
    @State private var bootstrapTier: BootstrapTier = .tier1IpOnly
    @State private var selectedPresetURLs: [String] = ["https://1.1.1.1/dns-query"]
    @State private var customBootstrapURL: String = ""

    // Step 2 redacted preview state
    @State private var preview: ProxyImportPreview? = nil
    @State private var previewReceivedAt: Date? = nil
    @State private var busy = false
    @State private var errorMessage: String? = nil
    @State private var needsExplicitDnsHint = false

    private var canPreview: Bool {
        guard !busy else { return false }
        switch selectedTab {
        case .localYaml:
            return yamlSourceIsVergeOneShot || selectedFileData != nil
        case .nodeUris:
            return !pastedNodeLinks.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
    }

    private var allEnteredBootstrapNameservers: [String] {
        var list = selectedPresetURLs
        let custom = customBootstrapURL.trimmingCharacters(in: .whitespacesAndNewlines)
        if !custom.isEmpty && !list.contains(custom) {
            list.append(custom)
        }
        return list
    }

    private var customBootstrapExceedsLimit: Bool {
        let custom = customBootstrapURL.trimmingCharacters(in: .whitespacesAndNewlines)
        return !custom.isEmpty && !selectedPresetURLs.contains(custom) && selectedPresetURLs.count >= 2
    }

    private var effectiveBootstrapNameservers: [String] {
        Array(allEnteredBootstrapNameservers.prefix(2))
    }

    private var bootstrapSelection: ProxyBootstrapDnsSelection {
        switch bootstrapTier {
        case .tier1IpOnly:
            return .ipOnlyZeroBootstrap
        case .tier2Explicit:
            return .explicitBootstrapDns(nameservers: effectiveBootstrapNameservers)
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            header
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 22) {
                    if let preview {
                        previewStepView(preview)
                    } else {
                        inputStepView
                    }
                    if let errorMessage, !errorMessage.isEmpty {
                        HStack(alignment: .top, spacing: 8) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(.orange)
                            Text(errorMessage)
                                .font(.callout)
                                .foregroundStyle(.orange)
                                .fixedSize(horizontal: false, vertical: true)
                                .textSelection(.enabled)
                        }
                    }
                }
                .padding(24)
            }
            Divider()
            footer
        }
        .frame(width: 680, height: 600)
        .onDisappear { scrubEphemeralInputs() }
    }

    private var header: some View {
        HStack(alignment: .firstTextBaseline) {
            VStack(alignment: .leading, spacing: 4) {
                Text(preview == nil ? "导入内置本地配置（离线）" : "核对脱敏预览并确认提交")
                    .font(.system(size: 18, weight: .semibold))
                Text(preview == nil
                     ? "仅支持离线本地文件与节点链接（VLESS / Trojan），不联网拉取远程订阅。"
                     : "请核对脱敏节点、拒绝明细与 Config Digest V2；确认提交后才会写入受保护快照。")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Text(preview == nil ? "第 1 / 2 步" : "第 2 / 2 步")
                .font(.caption)
                .foregroundStyle(.secondary)
                .monospacedDigit()
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 16)
    }

    // MARK: Step 1 — Strictly 2 Offline Tabs

    private var inputStepView: some View {
        VStack(alignment: .leading, spacing: 20) {
            Picker("导入来源", selection: $selectedTab) {
                ForEach(OfflineTab.allCases) { tab in
                    Text(tab.rawValue).tag(tab)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .onChange(of: selectedTab) { _ in
                errorMessage = nil
                needsExplicitDnsHint = false
            }

            if selectedTab == .localYaml {
                localYamlTabView
            } else {
                nodeUrisTabView
            }

            Divider()
            bootstrapDnsSelector
        }
    }

    private var localYamlTabView: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 12) {
                Button("选择本地 YAML 文件…") {
                    chooseLocalYamlFile()
                }
                .disabled(busy)

                Button("一次性读取本机 Clash Verge 配置") {
                    selectedFileData = nil
                    selectedFileName = ""
                    selectedFileBytes = 0
                    yamlSourceIsVergeOneShot = true
                    errorMessage = nil
                }
                .disabled(busy)

                Spacer()
            }

            if yamlSourceIsVergeOneShot {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    ProxyStatusIndicator(label: "已选择：一次性读取本机 Clash Verge 运行配置", tone: .ok)
                    Spacer()
                    Button("清除") { yamlSourceIsVergeOneShot = false }
                        .buttonStyle(.plain)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Text("仅执行一次性离线快照解析与白名单裁剪，不会订阅同步，也不会修改 Clash Verge 原文件。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else if selectedFileData != nil {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    ProxyStatusIndicator(
                        label: "已选择：\(selectedFileName)（\(ByteCountFormatter.string(fromByteCount: Int64(selectedFileBytes), countStyle: .file))）",
                        tone: .ok
                    )
                    Spacer()
                    Button("清除") {
                        selectedFileData = nil
                        selectedFileName = ""
                        selectedFileBytes = 0
                    }
                    .buttonStyle(.plain)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                }
            } else {
                Text("选择本地 `.yaml` / `.yml` 配置文件（上限 512 KiB），或点击一次性读取本机 Clash Verge 配置。解析过程仅保留白名单内的 VLESS / Trojan 节点与 `select` / `fallback` 组，自动剥离 `rules`、`proxy-providers`、`tun` 与外部控制器字段。")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private var nodeUrisTabView: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("粘贴 `vless://` 或 `trojan://` 节点链接（每行一条）")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                Spacer()
                if !pastedNodeLinks.isEmpty {
                    Button("清空") {
                        pastedNodeLinks = ""
                        errorMessage = nil
                    }
                    .buttonStyle(.plain)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                }
            }

            TextEditor(text: $pastedNodeLinks)
                .font(.system(size: 12, design: .monospaced))
                .frame(height: 150)
                .overlay(
                    RoundedRectangle(cornerRadius: 6)
                        .stroke(Color.secondary.opacity(0.25), lineWidth: 1)
                )

            Text("仅支持离线单节点链接（vless:// 与 trojan://），不支持远程 http:// / https:// 订阅 URL；凭据仅在网关预览阶段校验，预览页与界面状态绝不展示明文凭据。")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var bootstrapDnsSelector: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("引导 DNS 策略")
                    .font(.system(size: 14, weight: .semibold))
                Spacer()
                if needsExplicitDnsHint {
                    Text("检测到域名节点 · 请选择 Tier 2")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
            }

            Picker("引导 DNS 策略", selection: $bootstrapTier) {
                ForEach(BootstrapTier.allCases) { tier in
                    Text(tier.rawValue).tag(tier)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()

            if bootstrapTier == .tier1IpOnly {
                Text("推荐默认：要求全部代理节点使用公网 IP 字面量（并配置 TLS SNI/servername），引导解析器锁死 127.0.0.1:1，启动与运行期间零直连 DNS。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                VStack(alignment: .leading, spacing: 8) {
                    Text("适用于含域名型代理节点的配置。请勾选 1 至 2 个公网 IP 字面量加密 DoH/DoT（严禁系统 DNS、明文 UDP 53 或域名型解析器）：")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)

                    LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], alignment: .leading, spacing: 6) {
                        ForEach(ProxyBootstrapDnsPreset.all) { preset in
                            Toggle(isOn: presetBinding(for: preset.url)) {
                                Text(preset.label)
                                    .font(.system(size: 12))
                                    .lineLimit(1)
                            }
                            .toggleStyle(.checkbox)
                            .disabled(!selectedPresetURLs.contains(preset.url) && allEnteredBootstrapNameservers.count >= 2)
                        }
                    }

                    TextField("可选自定义 IP DoH/DoT（如 https://1.1.1.1/dns-query 或 tls://1.1.1.1:853）", text: $customBootstrapURL)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(size: 12, design: .monospaced))
                        .disabled(selectedPresetURLs.count >= 2 && customBootstrapURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                    if customBootstrapExceedsLimit {
                        Text("已勾选 2 个预设解析器，自定义地址超过上限无法同时生效；请先取消勾选 1 个预设或清空自定义地址。")
                            .font(.caption)
                            .foregroundStyle(.orange)
                            .fixedSize(horizontal: false, vertical: true)
                    } else if selectedPresetURLs.count >= 2 {
                        Text("已达 2 个引导解析器上限；如需改用自定义 IP DoH/DoT，请先取消勾选 1 个预设。")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
    }

    private func presetBinding(for url: String) -> Binding<Bool> {
        Binding(
            get: { selectedPresetURLs.contains(url) },
            set: { enabled in
                if enabled {
                    if !selectedPresetURLs.contains(url) && allEnteredBootstrapNameservers.count < 2 {
                        selectedPresetURLs.append(url)
                    }
                } else {
                    selectedPresetURLs.removeAll { $0 == url }
                }
            }
        )
    }

    // MARK: Step 2 — Redacted Preview Review

    private func previewStepView(_ item: ProxyImportPreview) -> some View {
        VStack(alignment: .leading, spacing: 18) {
            VStack(alignment: .leading, spacing: 8) {
                ProxyKeyValueRow(label: "导入来源", value: item.sourceKind.label)
                ProxyKeyValueRow(label: "入口代理组", value: item.entryGroup)
                ProxyKeyValueRow(
                    label: "Config Digest V2",
                    value: ProxyDigestFormatter.truncated(item.configDigestV2),
                    monospaced: true
                )
                .help(item.configDigestV2)
                ProxyKeyValueRow(
                    label: "引导 DNS",
                    value: "\(item.resolvedBootstrapPolicy?.title ?? item.bootstrapDnsPolicy)"
                        + (item.bootstrapNameservers.isEmpty ? "" : "（\(item.bootstrapNameservers.joined(separator: ", "))）")
                )
                if let receivedAt = previewReceivedAt {
                    TimelineView(.periodic(from: .now, by: 1.0)) { context in
                        let elapsed = Int(max(0, context.date.timeIntervalSince(receivedAt)))
                        let remain = max(0, Int(item.ttlSecs) - elapsed)
                        ProxyKeyValueRow(
                            label: "预览有效期",
                            value: remain > 0 ? "剩余约 \(remain) 秒（一次性确认令牌）" : "预览令牌已过期，请返回重新预览",
                            warning: remain == 0
                        )
                    }
                }
            }

            Divider()

            VStack(alignment: .leading, spacing: 8) {
                Text("通过校验的节点（\(item.proxies.count) 个 · 已脱敏）")
                    .font(.system(size: 14, weight: .semibold))
                ForEach(Array(item.proxies.enumerated()), id: \.element.id) { idx, node in
                    if idx > 0 { Divider() }
                    HStack(spacing: 10) {
                        Text(node.name)
                            .font(.system(size: 13, weight: .medium))
                            .lineLimit(1)
                        Text(node.protocol.uppercased())
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(.secondary)
                        Text(node.network.uppercased())
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(.secondary)
                        if node.hasReality {
                            Text("Reality")
                                .font(.system(size: 11, weight: .medium))
                                .foregroundStyle(ProxyInk.accent(scheme))
                        } else if node.tls {
                            Text("TLS")
                                .font(.system(size: 11, weight: .medium))
                                .foregroundStyle(ProxyInk.accent(scheme))
                        }
                        Spacer()
                        Text("\(["ip", "ipv4", "ipv6", "ip_literal"].contains(node.hostKind.lowercased()) ? "IP" : "域名") · \(node.serverHint)")
                            .font(.system(size: 12, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 5)
                }
            }

            if !item.groups.isEmpty {
                Divider()
                VStack(alignment: .leading, spacing: 6) {
                    Text("代理组（\(item.groups.count) 个）")
                        .font(.system(size: 14, weight: .semibold))
                    ForEach(item.groups) { group in
                        Text("\(group.name) [\(group.groupType)]：\(group.members.joined(separator: " → "))")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }

            if !item.diagnostics.allRejections.isEmpty {
                Divider()
                VStack(alignment: .leading, spacing: 8) {
                    Text("已拒绝的条目（\(item.diagnostics.allRejections.count) 项）")
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundStyle(.orange)
                    ForEach(item.diagnostics.allRejections) { rej in
                        VStack(alignment: .leading, spacing: 2) {
                            Text("\(rej.kind.label) #\(rej.index + 1)\(rej.name.map { " · \($0)" } ?? "")  [\(rej.code)]")
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(.orange)
                            Text(rej.reason)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
            }

            if !item.diagnostics.strippedFields.isEmpty {
                Divider()
                VStack(alignment: .leading, spacing: 4) {
                    Text("已自动剥离的顶层字段")
                        .font(.system(size: 13, weight: .semibold))
                    Text(item.diagnostics.strippedFields.joined(separator: "、"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }

    private var footer: some View {
        HStack(spacing: 12) {
            if preview != nil {
                Button("返回修改") {
                    preview = nil
                    previewReceivedAt = nil
                    errorMessage = nil
                }
                .disabled(busy)
            }
            Spacer()
            if busy {
                ProgressView().controlSize(.small)
            }
            Button("取消") {
                scrubEphemeralInputs()
                dismiss()
            }
            .disabled(busy)

            if let activePreview = preview {
                Button("确认提交配置") {
                    Task { await commitPreview(activePreview) }
                }
                .buttonStyle(.borderedProminent)
                .disabled(busy || activePreview.proxies.isEmpty)
            } else {
                Button("预览并校验") {
                    Task { await runPreview() }
                }
                .buttonStyle(.borderedProminent)
                .disabled(!canPreview)
            }
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 14)
    }

    // MARK: - Actions

    private func chooseLocalYamlFile() {
        let panel = NSOpenPanel()
        panel.title = "选择本地 YAML 配置文件"
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = [
            UTType(filenameExtension: "yaml"),
            UTType(filenameExtension: "yml"),
            .plainText
        ].compactMap { $0 }

        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let values = try url.resourceValues(forKeys: [.fileSizeKey, .isRegularFileKey])
            guard values.isRegularFile == true else {
                errorMessage = "只能选择常规本地文件，不支持目录或特殊文件。"
                return
            }
            if let size = values.fileSize, size > ProxyStore.maxImportInputBytes {
                errorMessage = ProxyRpcErrorCode.frameTooLarge.defaultMessage
                return
            }
            let data = try Data(contentsOf: url, options: [.mappedIfSafe])
            guard data.count <= ProxyStore.maxImportInputBytes else {
                errorMessage = ProxyRpcErrorCode.frameTooLarge.defaultMessage
                return
            }
            selectedFileData = data
            selectedFileName = url.lastPathComponent
            selectedFileBytes = data.count
            yamlSourceIsVergeOneShot = false
            errorMessage = nil
            needsExplicitDnsHint = false
        } catch {
            errorMessage = "无法读取所选文件：\(error.localizedDescription)"
        }
    }

    private func runPreview() async {
        busy = true
        errorMessage = nil
        needsExplicitDnsHint = false
        defer { busy = false }

        if bootstrapTier == .tier2Explicit {
            if allEnteredBootstrapNameservers.isEmpty {
                errorMessage = "请至少选择或输入 1 个公网 IP 字面量 DoH/DoT 引导解析器。"
                return
            }
            if allEnteredBootstrapNameservers.count > 2 {
                errorMessage = "最多只能指定 2 个引导解析器，请取消多余预设或清空自定义地址后重试。"
                return
            }
        }

        let sourceKind: ProxyImportSourceKind
        let rawData: Data?
        switch selectedTab {
        case .localYaml:
            if yamlSourceIsVergeOneShot {
                sourceKind = .vergeOneShot
                rawData = nil
            } else {
                sourceKind = .localYaml
                rawData = selectedFileData
            }
        case .nodeUris:
            sourceKind = .nodeUris
            rawData = Data(pastedNodeLinks.utf8)
        }

        do {
            let result = try await store.importPreview(
                sourceKind: sourceKind,
                rawData: rawData,
                bootstrapDns: bootstrapSelection
            )
            preview = result
            previewReceivedAt = Date()
        } catch {
            let rpcErr = ProxyRpcError.from(error)
            if rpcErr.code == .dnsBootstrapRequired {
                needsExplicitDnsHint = true
                bootstrapTier = .tier2Explicit
            }
            errorMessage = rpcErr.localizedDescription
        }
    }

    private func commitPreview(_ activePreview: ProxyImportPreview) async {
        busy = true
        errorMessage = nil
        defer { busy = false }

        do {
            let result = try await store.importCommit(preview: activePreview)
            scrubEphemeralInputs()
            onCommitted?(result)
            dismiss()
        } catch {
            let rpcErr = ProxyRpcError.from(error)
            if rpcErr.code == .previewExpired || rpcErr.code == .digestMismatch {
                preview = nil
                previewReceivedAt = nil
            }
            errorMessage = rpcErr.localizedDescription
        }
    }

    private func scrubEphemeralInputs() {
        pastedNodeLinks = ""
        selectedFileData = nil
        selectedFileName = ""
        selectedFileBytes = 0
        yamlSourceIsVergeOneShot = false
        preview = nil
        previewReceivedAt = nil
    }
}

// MARK: - Section 6: 住宅节点与多跳链式代理 (chain.*)

private struct ProxyChainsSection: View {
    @ObservedObject var store: ProxyStore
    @Environment(\.colorScheme) private var scheme
    @State private var showChainImportSheet = false
    @State private var confirmClearAll = false
    @State private var searchQuery: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .center, spacing: 12) {
                ProxySectionTitle("住宅节点与多跳链式代理")
                Spacer()
                if store.loadingChains {
                    ProgressView().controlSize(.small)
                }
                Button("刷新") {
                    Task { await store.refreshChains() }
                }
                .controlSize(.small)
                .disabled(!store.gatewayConnected || store.loadingChains)
                if !store.chainNodes.isEmpty {
                    Button("清空全部", role: .destructive) {
                        confirmClearAll = true
                    }
                    .controlSize(.small)
                    .disabled(!store.gatewayConnected || store.busyAction != nil)
                }
                Button("添加节点 / 链路 / YAML…") {
                    showChainImportSheet = true
                }
                .buttonStyle(.borderedProminent)
                .disabled(!store.gatewayConnected || store.busyAction != nil)
            }

            Text("支持 `vless://`（TLS·REALITY·WS·gRPC·H2·Vision）、`hysteria2://`/`hy2://`、`tuic://`、`trojan://`（TCP·WS·gRPC）、`vmess://`（AEAD）、`ss://`（AEAD）、`airlock://`、`cm://`、`socks5://`、`http://`、`ChainRouteConfig` JSON 与 Mihomo `.yaml`（自动合成 `dialer-proxy` 多跳链）。界面绝不回显明文凭据。")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            if !store.lastMihomoSkipped.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text("上次 Mihomo YAML 导入已跳过 \(store.lastMihomoSkipped.count) 个不安全或暂不支持节点（Fail-Closed）")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.orange)
                    ForEach(store.lastMihomoSkipped.prefix(8)) { item in
                        Text("• \(item.name) [\(item.kind)]: \(item.reason)")
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    if store.lastMihomoSkipped.count > 8 {
                        Text("… 其余 \(store.lastMihomoSkipped.count - 8) 项已省略。")
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.orange.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
            }

            if let digest = store.chainDigestV2, !digest.isEmpty {
                ProxyKeyValueRow(
                    label: "配置摘要 V2",
                    value: ProxyDigestFormatter.truncated(digest),
                    monospaced: true
                )
                .help(digest)
            }

            if store.chainNodes.isEmpty {
                Text("暂无已导入的住宅节点或多跳链路。点击「添加节点 / 链路 / YAML…」添加（支持合并导入）。")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 6)
            } else {
                let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                let filtered = q.isEmpty
                    ? store.chainNodes
                    : store.chainNodes.filter { node in
                        node.name.lowercased().contains(q)
                            || node.`protocol`.lowercased().contains(q)
                            || node.serverHint.lowercased().contains(q)
                    }
                if store.chainNodes.count > 5 {
                    HStack(spacing: 8) {
                        Image(systemName: "magnifyingglass")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        TextField("搜索节点名、协议或服务器…", text: $searchQuery)
                            .textFieldStyle(.plain)
                            .font(.system(size: 12))
                        if !searchQuery.isEmpty {
                            Button {
                                searchQuery = ""
                            } label: {
                                Image(systemName: "xmark.circle.fill")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            .buttonStyle(.plain)
                        }
                        Text("显示 \(filtered.count) / \(store.chainNodes.count)")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .monospacedDigit()
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                }
                if filtered.isEmpty {
                    Text("没有匹配「\(searchQuery.trimmingCharacters(in: .whitespacesAndNewlines))」的节点或链路。")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .padding(.vertical, 6)
                } else {
                    VStack(spacing: 0) {
                        ForEach(Array(filtered.enumerated()), id: \.element.id) { idx, node in
                            if idx > 0 { Divider() }
                            chainRow(node)
                        }
                    }
                }
            }
        }
        .sheet(isPresented: $showChainImportSheet) {
            ProxyChainImportSheet(store: store)
        }
        .confirmationDialog("清空全部节点与链路？", isPresented: $confirmClearAll, titleVisibility: .visible) {
            Button("确认清空", role: .destructive) {
                Task { await store.deleteChain(name: nil) }
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("将删除当前托管配置中的所有住宅节点与多跳链路。")
        }
    }

    private func chainRow(_ node: CoreNodeSummaryDTO) -> some View {
        let probe = store.chainProbeResults[node.name]
        let isProbing = store.probingChainNode == node.name
        let isActive = store.chainActiveNode == node.name

        return HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 7) {
                    if isActive {
                        Circle().fill(ProxyInk.teal).frame(width: 6, height: 6)
                    }
                    Text(node.name)
                        .font(.system(size: 13, weight: .semibold))
                    if isActive {
                        Text("当前")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundStyle(ProxyInk.accent(scheme))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1)
                            .background(ProxyInk.teal.opacity(0.14), in: Capsule())
                    }
                    ProxyProtocolBadge(label: node.`protocol`)
                    if node.hopCount > 1 {
                        Text("\(node.hopCount) 跳链路")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundStyle(ProxyInk.accent(scheme))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1)
                            .background(ProxyInk.teal.opacity(0.14), in: Capsule())
                    }
                    if node.hasAuth {
                        Text("已设鉴权")
                            .font(.system(size: 10))
                            .foregroundStyle(.secondary)
                    }
                    if node.tls {
                        Text("TLS")
                            .font(.system(size: 10, weight: .medium))
                            .foregroundStyle(ProxyInk.accent(scheme))
                    }
                }
                HStack(spacing: 8) {
                    Text(node.serverHint)
                    if !node.hopKinds.isEmpty {
                        Text("· " + node.hopKinds.joined(separator: " → "))
                    }
                    if let cc = node.expectedExitCountry, !cc.isEmpty {
                        Text("· 预期出口 \(cc)")
                    }
                    if let p = probe {
                        if p.ok {
                            Text("· \(p.rttMs.map { "\($0) ms" } ?? "可达")\(p.egressCountry.map { " (\($0))" } ?? "")")
                                .foregroundStyle(ProxyInk.accent(scheme))
                        } else {
                            Text("· 探测失败: \(p.error ?? "不可达")")
                                .foregroundStyle(.orange)
                        }
                    }
                }
                .font(.system(size: 11))
                .foregroundStyle(.secondary)
                .monospacedDigit()
                .lineLimit(1)
            }

            Spacer()

            if store.isCmCoreActive && !isActive && store.gatewayConnected {
                Button("设为当前") {
                    Task {
                        await store.selectNode(group: "cm-core", node: node.name)
                        await store.refreshChains()
                    }
                }
                .controlSize(.small)
                .disabled(store.busyAction != nil || !store.gatewayConnected)
            }

            Button(isProbing ? "探测中…" : "探测") {
                Task { await store.probeChain(name: node.name) }
            }
            .controlSize(.small)
            .disabled(!store.gatewayConnected || store.probingChainNode != nil)

            Button("删除", role: .destructive) {
                Task { await store.deleteChain(name: node.name) }
            }
            .controlSize(.small)
            .disabled(!store.gatewayConnected || store.busyAction != nil)
        }
        .padding(.vertical, 8)
    }
}

private struct ProxyChainImportSheet: View {
    @ObservedObject var store: ProxyStore
    @Environment(\.dismiss) private var dismiss

    @State private var inputText: String = ""
    @State private var mergeMode: Bool = true
    @State private var busy: Bool = false
    @State private var errorText: String? = nil

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("导入住宅节点与多跳链路（Zero-Secret）")
                .font(.system(size: 16, weight: .semibold))
            Text("支持每行一条 `vless://` / `hysteria2://` / `hy2://` / `tuic://` / `trojan://` / `vmess://` / `ss://` / `airlock://` / `cm://` / `socks5://` / `http://` URI、完整的 `ChainRouteConfig` JSON，或 Mihomo/Clash YAML（`proxies:` + `dialer-proxy` 自动合成多跳链路）。提交或关闭后立即清空明文输入，返回摘要绝不含任何密钥。")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            TextEditor(text: $inputText)
                .font(.system(size: 12, design: .monospaced))
                .frame(minHeight: 160)
                .overlay(RoundedRectangle(cornerRadius: 6).stroke(Color.secondary.opacity(0.3)))
            Toggle("合并到现有节点列表（取消勾选则替换全部）", isOn: $mergeMode)
                .font(.callout)
            if let err = errorText, !err.isEmpty {
                Text(err).font(.callout).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Button("读取 JSON/YAML/文本…") { chooseFile() }.disabled(busy)
                Spacer()
                Button("取消", role: .cancel) {
                    scrub()
                    dismiss()
                }.disabled(busy)
                Button(busy ? "导入中…" : "提交导入") { submit() }
                    .buttonStyle(.borderedProminent)
                    .disabled(busy || inputText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(22)
        .frame(width: 580)
        .onDisappear { scrub() }
    }

    private func scrub() {
        inputText = ""
        errorText = nil
    }

    private func chooseFile() {
        let panel = NSOpenPanel()
        panel.title = "选择住宅节点、链路 JSON 或 Mihomo YAML 文件"
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        var types: [UTType] = [.json, .plainText]
        if let yamlType = UTType(filenameExtension: "yaml") { types.append(yamlType) }
        if let ymlType = UTType(filenameExtension: "yml") { types.append(ymlType) }
        panel.allowedContentTypes = types
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let values = try url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
            guard values.isRegularFile == true else {
                errorText = "只能选择常规本地文件，不支持目录、FIFO 或特殊文件。"
                return
            }
            if let size = values.fileSize, size > ProxyStore.maxImportInputBytes {
                errorText = ProxyRpcErrorCode.frameTooLarge.defaultMessage
                return
            }
            let handle = try FileHandle(forReadingFrom: url)
            defer { try? handle.close() }
            let data = try handle.read(upToCount: ProxyStore.maxImportInputBytes + 1) ?? Data()
            guard data.count <= ProxyStore.maxImportInputBytes else {
                errorText = ProxyRpcErrorCode.frameTooLarge.defaultMessage
                return
            }
            guard let text = String(data: data, encoding: .utf8) else {
                errorText = "文件不是有效的 UTF-8 文本。"
                return
            }
            inputText = text
            errorText = nil
        } catch {
            errorText = "读取文件失败：\(error.localizedDescription)"
        }
    }

    private func submit() {
        busy = true
        errorText = nil
        let payload = inputText
        inputText = ""
        Task {
            do {
                if ProxyStore.looksLikeMihomoYaml(payload) {
                    _ = try await store.importMihomoYaml(content: payload, merge: mergeMode)
                } else {
                    _ = try await store.importChain(content: payload, merge: mergeMode)
                }
                busy = false
                dismiss()
            } catch {
                errorText = ProxyRpcError.from(error).localizedDescription
                busy = false
            }
        }
    }
}
