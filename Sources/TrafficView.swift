import SwiftUI
import AppKit

// MARK: - Traffic Monitor & Interception DTOs (Zero-Secret, Matches gateway-rs/src/intercept.rs)

enum TrafficPolicyModeKind: String, Codable, CaseIterable, Identifiable, Sendable {
    case observe = "observe"
    case denyList = "deny_list"
    case allowList = "allow_list"

    var id: String { rawValue }

    var title: String {
        switch self {
        case .observe: return "仅监控观察"
        case .denyList: return "黑名单阻断"
        case .allowList: return "严格白名单"
        }
    }

    var subtitle: String {
        switch self {
        case .observe:
            return "记录全部连接与域名，仅强制阻断内网 SSRF 与 SNI 域前置伪造。"
        case .denyList:
            return "默认放行，立即阻断命中「阻断规则」的域名并可秒断活跃连接。"
        case .allowList:
            return "零信任白名单：仅放行显式允许的域名（如 Anthropic / GitHub / npm / crates.io），其余一律阻断。"
        }
    }
}

enum TrafficRuleAction: String, Codable, CaseIterable, Identifiable, Sendable {
    case allow = "allow"
    case deny = "deny"

    var id: String { rawValue }

    var label: String {
        switch self {
        case .allow: return "放行"
        case .deny: return "阻断"
        }
    }
}

enum TrafficAppTag: String, Codable, CaseIterable, Identifiable, Sendable {
    case claudeDesktop = "claude_desktop"
    case claudeCode = "claude_code"
    case protectedChrome = "protected_chrome"
    case protectedOther = "protected_other"
    case unprotected = "unprotected"
    case unknown = "unknown"

    var id: String { rawValue }

    var label: String {
        switch self {
        case .claudeDesktop: return "Claude Desktop"
        case .claudeCode: return "Claude Code"
        case .protectedChrome: return "专用浏览器"
        case .protectedOther: return "受保护进程"
        case .unprotected: return "未受保护进程"
        case .unknown: return "本地进程"
        }
    }

    var symbol: String {
        switch self {
        case .claudeDesktop: return "sparkles"
        case .claudeCode: return "terminal"
        case .protectedChrome: return "globe"
        case .protectedOther: return "shield.lefthalf.filled"
        case .unprotected: return "exclamationmark.triangle"
        case .unknown: return "app"
        }
    }
}

struct TrafficRuleItem: Codable, Equatable, Identifiable, Sendable {
    let id: String
    var pattern: String
    var action: TrafficRuleAction
    var appScope: TrafficAppTag?
    var builtin: Bool
    var note: String?

    enum CodingKeys: String, CodingKey {
        case id
        case pattern
        case action
        case appScope = "app_scope"
        case builtin
        case note
    }
}

struct TrafficPolicyConfigDTO: Codable, Equatable, Sendable {
    var mode: TrafficPolicyModeKind
    var requireSniMatch: Bool
    var strictProtectedInbound: Bool
    var antiLocationLevel: AntiLocationLevelKind
    var rules: [TrafficRuleItem]

    static let empty = TrafficPolicyConfigDTO(
        mode: .observe,
        requireSniMatch: true,
        strictProtectedInbound: false,
        antiLocationLevel: .standard,
        rules: []
    )

    enum CodingKeys: String, CodingKey {
        case mode
        case requireSniMatch = "require_sni_match"
        case strictProtectedInbound = "strict_protected_inbound"
        case antiLocationLevel = "anti_location_level"
        case rules
    }

    init(
        mode: TrafficPolicyModeKind,
        requireSniMatch: Bool,
        strictProtectedInbound: Bool,
        antiLocationLevel: AntiLocationLevelKind = .standard,
        rules: [TrafficRuleItem]
    ) {
        self.mode = mode
        self.requireSniMatch = requireSniMatch
        self.strictProtectedInbound = strictProtectedInbound
        self.antiLocationLevel = antiLocationLevel
        self.rules = rules
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        mode = try c.decodeIfPresent(TrafficPolicyModeKind.self, forKey: .mode) ?? .observe
        requireSniMatch = try c.decodeIfPresent(Bool.self, forKey: .requireSniMatch) ?? true
        strictProtectedInbound = try c.decodeIfPresent(Bool.self, forKey: .strictProtectedInbound) ?? false
        antiLocationLevel = try c.decodeIfPresent(AntiLocationLevelKind.self, forKey: .antiLocationLevel) ?? .standard
        rules = try c.decodeIfPresent([TrafficRuleItem].self, forKey: .rules) ?? []
    }
}

struct TrafficFlowRecord: Codable, Equatable, Identifiable, Sendable {
    let flowId: UInt64
    let startedAtUnixMs: UInt64
    let endedAtUnixMs: UInt64?
    let appTag: TrafficAppTag
    let pid: UInt32
    let exeName: String
    let signingId: String
    let host: String
    let port: UInt16
    let sni: String?
    let `protocol`: String
    let node: String
    let verdict: String
    let reason: String
    let ruleId: String?
    let bytesUp: UInt64
    let bytesDown: UInt64
    let rttMs: UInt64?

    var id: UInt64 { flowId }

    var isActive: Bool { verdict == "active" }

    var isBlocked: Bool {
        verdict == "blocked_policy"
            || verdict == "blocked_location_telemetry"
            || verdict == "blocked_ssrf"
            || verdict == "blocked_sni_mismatch"
            || verdict == "blocked_unauthorized_pid"
            || verdict == "killed_by_user"
    }

    var verdictLabel: String {
        switch verdict {
        case "active": return "活跃"
        case "closed": return "已结束"
        case "blocked_policy": return "规则拦截"
        case "blocked_location_telemetry": return "定位遥测拦截"
        case "blocked_ssrf": return "SSRF 拦截"
        case "blocked_sni_mismatch": return "SNI 伪造拦截"
        case "blocked_unauthorized_pid": return "未授权进程"
        case "killed_by_user": return "手动断开"
        case "revoked_by_gate": return "网关撤权"
        case "upstream_error": return "隧道异常"
        default: return verdict
        }
    }

    enum CodingKeys: String, CodingKey {
        case flowId = "flow_id"
        case startedAtUnixMs = "started_at_unix_ms"
        case endedAtUnixMs = "ended_at_unix_ms"
        case appTag = "app_tag"
        case pid
        case exeName = "exe_name"
        case signingId = "signing_id"
        case host
        case port
        case sni
        case `protocol` = "protocol"
        case node
        case verdict
        case reason
        case ruleId = "rule_id"
        case bytesUp = "bytes_up"
        case bytesDown = "bytes_down"
        case rttMs = "rtt_ms"
    }
}

struct TrafficSnapshotDTO: Codable, Equatable, Sendable {
    let policy: TrafficPolicyConfigDTO
    let activeCount: Int
    let totalFlows: UInt64
    let blockedFlows: UInt64
    let locationTelemetryBlockedTotal: UInt64
    let totalBytesUp: UInt64
    let totalBytesDown: UInt64
    let flows: [TrafficFlowRecord]

    static let empty = TrafficSnapshotDTO(
        policy: .empty,
        activeCount: 0,
        totalFlows: 0,
        blockedFlows: 0,
        locationTelemetryBlockedTotal: 0,
        totalBytesUp: 0,
        totalBytesDown: 0,
        flows: []
    )

    enum CodingKeys: String, CodingKey {
        case policy
        case activeCount = "active_count"
        case totalFlows = "total_flows"
        case blockedFlows = "blocked_flows"
        case locationTelemetryBlockedTotal = "location_telemetry_blocked_total"
        case totalBytesUp = "total_bytes_up"
        case totalBytesDown = "total_bytes_down"
        case flows
    }

    init(
        policy: TrafficPolicyConfigDTO,
        activeCount: Int,
        totalFlows: UInt64,
        blockedFlows: UInt64,
        locationTelemetryBlockedTotal: UInt64 = 0,
        totalBytesUp: UInt64,
        totalBytesDown: UInt64,
        flows: [TrafficFlowRecord]
    ) {
        self.policy = policy
        self.activeCount = activeCount
        self.totalFlows = totalFlows
        self.blockedFlows = blockedFlows
        self.locationTelemetryBlockedTotal = locationTelemetryBlockedTotal
        self.totalBytesUp = totalBytesUp
        self.totalBytesDown = totalBytesDown
        self.flows = flows
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        policy = try c.decodeIfPresent(TrafficPolicyConfigDTO.self, forKey: .policy) ?? .empty
        activeCount = try c.decodeIfPresent(Int.self, forKey: .activeCount) ?? 0
        totalFlows = try c.decodeIfPresent(UInt64.self, forKey: .totalFlows) ?? 0
        blockedFlows = try c.decodeIfPresent(UInt64.self, forKey: .blockedFlows) ?? 0
        locationTelemetryBlockedTotal = try c.decodeIfPresent(UInt64.self, forKey: .locationTelemetryBlockedTotal) ?? 0
        totalBytesUp = try c.decodeIfPresent(UInt64.self, forKey: .totalBytesUp) ?? 0
        totalBytesDown = try c.decodeIfPresent(UInt64.self, forKey: .totalBytesDown) ?? 0
        flows = try c.decodeIfPresent([TrafficFlowRecord].self, forKey: .flows) ?? []
    }
}

// MARK: - TrafficStore

@MainActor final class TrafficStore: ObservableObject {
    @Published var snapshot: TrafficSnapshotDTO = .empty
    @Published var shieldStatus: AntiLocationStatusDTO? = nil
    @Published var policyPacks: [PolicyPackDescriptorDTO] = []
    @Published var activePackId: String = ""
    @Published var gatewayConnected: Bool = false
    @Published var loading: Bool = false
    @Published var busy: Bool = false
    @Published var feedback: String? = nil
    @Published var feedbackIsError: Bool = false

    var rpcHandler: ((String, [String: Any]) async throws -> [String: Any])?

    private var policyEpoch: UInt64 = 0
    private var inFlightRefreshes: Int = 0
    private var nextRefreshSeq: UInt64 = 0
    private var latestAppliedRefreshSeq: UInt64 = 0
    private var feedbackFromPollError: Bool = false

    func setConnected(_ connected: Bool) {
        gatewayConnected = connected
        if connected {
            Task {
                await refreshSnapshot()
                await refreshShieldStatus()
                await refreshPolicyPacks()
            }
        }
    }

    func refreshShieldStatus() async {
        guard gatewayConnected, let handler = rpcHandler else { return }
        do {
            let dict = try await handler("shield.status", [:])
            let data = try JSONSerialization.data(withJSONObject: dict, options: [])
            let res = try JSONDecoder().decode(ShieldStatusResultDTO.self, from: data)
            shieldStatus = res.status
        } catch {
            // Gracefully ignore when older backend does not expose `shield.status`.
        }
    }

    func setShieldLevel(_ level: AntiLocationLevelKind) async {
        guard gatewayConnected, let handler = rpcHandler, !busy else { return }
        busy = true
        defer { busy = false }
        do {
            let dict = try await handler("shield.set_level", ["level": level.rawValue])
            let data = try JSONSerialization.data(withJSONObject: dict, options: [])
            let res = try JSONDecoder().decode(ShieldSetLevelResultDTO.self, from: data)
            shieldStatus = res.status
            feedback = "已切换防定位遥测护盾为「\(res.level.displayName)」。"
            feedbackIsError = false
            feedbackFromPollError = false
            await refreshSnapshot(force: true)
        } catch {
            feedback = "切换防定位等级失败：\(error.localizedDescription)"
            feedbackIsError = true
            feedbackFromPollError = false
        }
    }

    func refreshPolicyPacks() async {
        guard gatewayConnected, let handler = rpcHandler else { return }
        do {
            let dict = try await handler("policy_packs.list", [:])
            let data = try JSONSerialization.data(withJSONObject: dict, options: [])
            let res = try JSONDecoder().decode(PolicyPacksListResultDTO.self, from: data)
            policyPacks = res.packs
            if activePackId.isEmpty, let first = res.packs.first {
                activePackId = first.id
            }
        } catch {
            // Gracefully ignore when older backend does not expose `policy_packs.list`.
        }
    }

    func applyPolicyPack(_ packId: String) async {
        guard gatewayConnected, let handler = rpcHandler, !busy else { return }
        busy = true
        defer { busy = false }
        do {
            let dict = try await handler("policy_packs.apply", ["pack_id": packId])
            let data = try JSONSerialization.data(withJSONObject: dict, options: [])
            let res = try JSONDecoder().decode(PolicyPacksApplyResultDTO.self, from: data)
            activePackId = res.packId
            feedback = "已应用策略包「\(res.pack.displayName)」（\(res.pack.rules.count) 条规则）。"
            feedbackIsError = false
            feedbackFromPollError = false
            await refreshSnapshot(force: true)
            await refreshShieldStatus()
        } catch {
            feedback = "应用策略包失败：\(error.localizedDescription)"
            feedbackIsError = true
            feedbackFromPollError = false
        }
    }

    func refreshSnapshot(limit: Int = 200, force: Bool = false) async {
        guard gatewayConnected, let handler = rpcHandler else { return }
        if !force && loading { return }
        let epoch = policyEpoch
        nextRefreshSeq &+= 1
        let seq = nextRefreshSeq
        inFlightRefreshes += 1
        loading = true
        defer {
            inFlightRefreshes = max(0, inFlightRefreshes - 1)
            loading = inFlightRefreshes > 0
        }
        do {
            let dict = try await handler("traffic.snapshot", ["limit": limit])
            let data = try JSONSerialization.data(withJSONObject: dict, options: [])
            let decoded = try JSONDecoder().decode(TrafficSnapshotDTO.self, from: data)
            guard epoch == policyEpoch, seq > latestAppliedRefreshSeq else { return }
            latestAppliedRefreshSeq = seq
            snapshot = decoded
            if feedbackFromPollError {
                feedback = nil
                feedbackIsError = false
                feedbackFromPollError = false
            }
        } catch is CancellationError {
            return
        } catch {
            guard epoch == policyEpoch else { return }
            feedback = error.localizedDescription
            feedbackIsError = true
            feedbackFromPollError = true
        }
    }

    func updatePolicy(_ policy: TrafficPolicyConfigDTO, killMatchingDeny: Bool = true) async {
        guard gatewayConnected, let handler = rpcHandler, !busy else { return }
        busy = true
        defer { busy = false }
        policyEpoch &+= 1
        do {
            let encoded = try JSONEncoder().encode(policy)
            guard let policyDict = try JSONSerialization.jsonObject(with: encoded) as? [String: Any] else {
                return
            }
            let payload: [String: Any] = [
                "policy": policyDict,
                "kill_matching_deny": killMatchingDeny
            ]
            let dict = try await handler("traffic.set_policy", payload)
            policyEpoch &+= 1
            let appliedPolicy: TrafficPolicyConfigDTO
            if let data = try? JSONSerialization.data(withJSONObject: dict, options: []),
               let applied = try? JSONDecoder().decode(TrafficPolicyConfigDTO.self, from: data) {
                appliedPolicy = applied
                snapshot = TrafficSnapshotDTO(
                    policy: applied,
                    activeCount: snapshot.activeCount,
                    totalFlows: snapshot.totalFlows,
                    blockedFlows: snapshot.blockedFlows,
                    locationTelemetryBlockedTotal: snapshot.locationTelemetryBlockedTotal,
                    totalBytesUp: snapshot.totalBytesUp,
                    totalBytesDown: snapshot.totalBytesDown,
                    flows: snapshot.flows
                )
            } else {
                appliedPolicy = policy
            }
            feedback = "已更新流量拦截策略（\(appliedPolicy.mode.title)）。"
            feedbackIsError = false
            feedbackFromPollError = false
            await refreshSnapshot(force: true)
        } catch is CancellationError {
            return
        } catch {
            feedback = "更新策略失败：\(error.localizedDescription)"
            feedbackIsError = true
            feedbackFromPollError = false
        }
    }

    func killFlow(_ flowId: UInt64) async {
        guard gatewayConnected, let handler = rpcHandler else { return }
        policyEpoch &+= 1
        do {
            let dict = try await handler("traffic.kill_flow", ["flow_id": flowId])
            policyEpoch &+= 1
            let killed = (dict["killed"] as? Bool) == true
            if killed {
                feedback = "已断开连接 #\(flowId)。"
                feedbackIsError = false
            } else {
                feedback = "连接 #\(flowId) 已结束或未找到活跃连接。"
                feedbackIsError = true
            }
            feedbackFromPollError = false
            await refreshSnapshot(force: true)
        } catch is CancellationError {
            return
        } catch {
            feedback = "断开连接失败：\(error.localizedDescription)"
            feedbackIsError = true
            feedbackFromPollError = false
        }
    }

    func quickAddRule(pattern: String, action: TrafficRuleAction, switchToDenyIfObserve: Bool = false) async {
        let trimmed = pattern.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty else { return }
        var next = snapshot.policy
        if !next.rules.contains(where: { $0.pattern.lowercased() == trimmed && $0.action == action }) {
            let id = "user-\(Int(Date().timeIntervalSince1970))-\(next.rules.count + 1)"
            next.rules.insert(
                TrafficRuleItem(
                    id: id,
                    pattern: trimmed,
                    action: action,
                    appScope: nil,
                    builtin: false,
                    note: action == .deny ? "手动阻断" : "手动放行"
                ),
                at: 0
            )
        }
        if switchToDenyIfObserve && action == .deny && next.mode == .observe {
            next.mode = .denyList
        }
        await updatePolicy(next, killMatchingDeny: action == .deny)
    }

    func removeRule(id: String) async {
        var next = snapshot.policy
        next.rules.removeAll { $0.id == id }
        await updatePolicy(next, killMatchingDeny: false)
    }
}

// MARK: - TrafficPage View (macOS System Settings Style)

private enum TrafficInk {
    static let teal = Color(red: 0.02, green: 0.51, blue: 0.45)
    static let mint = Color(red: 0.36, green: 0.95, blue: 0.77)
    static func accent(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? mint : Color(red: 0, green: 0.41, blue: 0.36)
    }
}

struct TrafficPage: View {
    @ObservedObject var store: TrafficStore
    @Environment(\.colorScheme) private var scheme

    @State private var searchText: String = ""
    @State private var showBlockedOnly: Bool = false
    @State private var autoRefresh: Bool = true
    @State private var newRulePattern: String = ""
    @State private var newRuleAction: TrafficRuleAction = .deny

    private var filteredFlows: [TrafficFlowRecord] {
        store.snapshot.flows.filter { flow in
            if showBlockedOnly && !flow.isBlocked { return false }
            let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if q.isEmpty { return true }
            return flow.host.lowercased().contains(q)
                || (flow.sni?.lowercased().contains(q) ?? false)
                || flow.appTag.label.lowercased().contains(q)
                || flow.exeName.lowercased().contains(q)
                || flow.verdictLabel.lowercased().contains(q)
        }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 30) {
                headerMetricsSection
                Divider()
                antiLocationAndPacksSection
                Divider()
                policyControlSection
                Divider()
                connectionsSection
                Divider()
                rulesSection
            }
            .frame(maxWidth: 1040, alignment: .leading)
            .padding(.horizontal, 34)
            .padding(.top, 18)
            .padding(.bottom, 32)
            .frame(maxWidth: .infinity)
        }
        .onAppear {
            Task {
                await store.refreshSnapshot()
                await store.refreshShieldStatus()
                await store.refreshPolicyPacks()
            }
        }
        .task(id: autoRefresh) {
            guard autoRefresh else { return }
            while !Task.isCancelled {
                do {
                    try await Task.sleep(nanoseconds: 1_500_000_000)
                } catch {
                    return
                }
                guard !Task.isCancelled else { return }
                if store.gatewayConnected {
                    await store.refreshSnapshot()
                }
            }
        }
    }

    private var headerMetricsSection: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 12) {
                Text("内核级连接监控与拦截")
                    .font(.system(size: 16, weight: .semibold))
                Spacer()
                Toggle("实时刷新", isOn: $autoRefresh)
                    .toggleStyle(.switch)
                    .controlSize(.small)
                Button("刷新") {
                    Task { await store.refreshSnapshot() }
                }
                .controlSize(.small)
                .disabled(!store.gatewayConnected || store.loading)
            }

            Text("基于 Darwin 进程归属（CMStatus）与零 MITM TLS SNI 校验，在受保护应用发起上游隧道前完成目标核验，拦截时不向远端发送任何字节。")
                .font(.caption)
                .foregroundStyle(.secondary)

            HStack(spacing: 24) {
                metricBox("活跃连接", value: "\(store.snapshot.activeCount)", accent: true)
                metricBox("累计请求", value: "\(store.snapshot.totalFlows)", accent: false)
                metricBox("已拦截", value: "\(store.snapshot.blockedFlows)", warn: store.snapshot.blockedFlows > 0)
                metricBox("定位遥测拦截", value: "\(store.snapshot.locationTelemetryBlockedTotal)", accent: store.snapshot.locationTelemetryBlockedTotal > 0)
                metricBox("累计上传", value: formatBytes(store.snapshot.totalBytesUp), accent: false)
                metricBox("累计下载", value: formatBytes(store.snapshot.totalBytesDown), accent: false)
            }
            .padding(.top, 4)

            if let msg = store.feedback, !msg.isEmpty {
                Text(msg)
                    .font(.callout)
                    .foregroundStyle(store.feedbackIsError ? Color.orange : TrafficInk.accent(scheme))
            }
        }
    }

    private var antiLocationAndPacksSection: some View {
        let level = store.shieldStatus?.level ?? store.snapshot.policy.antiLocationLevel
        let blockedTotal = max(store.shieldStatus?.blockedTotal ?? 0, store.snapshot.locationTelemetryBlockedTotal)
        return VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                Text("防定位遥测护盾（AntiLocationShield）与策略包")
                    .font(.system(size: 16, weight: .semibold))
                Text(level.displayName)
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(level == .off ? .orange : TrafficInk.accent(scheme))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 2)
                    .background((level == .off ? Color.orange : TrafficInk.teal).opacity(0.14), in: Capsule())
                if store.shieldStatus?.zeroMitmVerified != false {
                    Text("零 MITM")
                        .font(.system(size: 10, weight: .medium))
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.secondary.opacity(0.12), in: Capsule())
                }
                Spacer()
                Text("累计拦截 \(blockedTotal) 次")
                    .font(.caption)
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
            }

            HStack(spacing: 16) {
                Picker("防定位等级", selection: Binding(
                    get: { level },
                    set: { newLevel in
                        Task { await store.setShieldLevel(newLevel) }
                    }
                )) {
                    ForEach(AntiLocationLevelKind.allCases) { item in
                        Text(item.displayName).tag(item)
                    }
                }
                .pickerStyle(.segmented)
                .frame(maxWidth: 320)
                .disabled(!store.gatewayConnected || store.busy)

                Spacer()

                HStack(spacing: 8) {
                    Text("策略包")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                    Picker("策略包", selection: $store.activePackId) {
                        if store.policyPacks.isEmpty {
                            Text("claude_ai_strict").tag("claude_ai_strict")
                            Text("cross_border_ecommerce").tag("cross_border_ecommerce")
                            Text("ai_multi_provider").tag("ai_multi_provider")
                            Text("privacy_audit").tag("privacy_audit")
                            Text("custom").tag("custom")
                        } else {
                            ForEach(store.policyPacks) { pack in
                                Text(pack.displayName).tag(pack.id)
                            }
                        }
                    }
                    .labelsHidden()
                    .frame(width: 210)
                    Button("应用策略包") {
                        let id = store.activePackId.isEmpty ? "privacy_audit" : store.activePackId
                        Task { await store.applyPolicyPack(id) }
                    }
                    .controlSize(.small)
                    .buttonStyle(.borderedProminent)
                    .disabled(!store.gatewayConnected || store.busy)
                }
            }

            if let byCat = store.shieldStatus?.blockedByCategory, !byCat.isEmpty {
                let sorted = byCat.sorted { $0.key < $1.key }
                HStack(spacing: 10) {
                    ForEach(sorted, id: \.key) { key, count in
                        Text("\(categoryLabel(key)): \(count)")
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(count > 0 ? Color.orange : .secondary)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(Color.secondary.opacity(0.08), in: Capsule())
                    }
                }
            }

            if let pack = store.policyPacks.first(where: { $0.id == store.activePackId }) {
                Text("\(pack.description)（推荐槽位等级: \(pack.defaults.recommendedSlotTier) · 规则数: \(pack.rules.count)）")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            if let disclosure = store.shieldStatus?.mobileGmsSharedDomainDisclosure, !disclosure.isEmpty {
                HStack(alignment: .top, spacing: 6) {
                    Image(systemName: "info.circle").foregroundStyle(.secondary).font(.caption)
                    Text(disclosure)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(8)
                .background(Color.secondary.opacity(0.06), in: RoundedRectangle(cornerRadius: 6))
            }
        }
    }

    private func categoryLabel(_ raw: String) -> String {
        switch raw {
        case "google_gls": return "Google GLS"
        case "apple_location": return "Apple 定位"
        case "mozilla_mls": return "Mozilla MLS"
        case "microsoft_location": return "Microsoft 定位"
        case "china_geo_sdk": return "国内定位 SDK"
        case "webrtc_stun_turn": return "WebRTC STUN/TURN"
        case "carrier_geo": return "运营商/Wi-Fi"
        default: return raw
        }
    }

    private var policyControlSection: some View {
        let policy = store.snapshot.policy
        return VStack(alignment: .leading, spacing: 14) {
            Text("拦截模式与安全开关")
                .font(.system(size: 16, weight: .semibold))

            Picker("拦截模式", selection: Binding(
                get: { policy.mode },
                set: { newMode in
                    var updated = policy
                    updated.mode = newMode
                    Task { await store.updatePolicy(updated) }
                }
            )) {
                ForEach(TrafficPolicyModeKind.allCases) { mode in
                    Text(mode.title).tag(mode)
                }
            }
            .pickerStyle(.segmented)
            .frame(maxWidth: 420)
            .disabled(!store.gatewayConnected || store.busy)

            Text(policy.mode.subtitle)
                .font(.caption)
                .foregroundStyle(.secondary)

            HStack(spacing: 28) {
                Toggle("强制校验 TLS ClientHello SNI 一致性（防域前置 · 零 MITM）", isOn: Binding(
                    get: { policy.requireSniMatch },
                    set: { val in
                        var updated = policy
                        updated.requireSniMatch = val
                        Task { await store.updatePolicy(updated, killMatchingDeny: false) }
                    }
                ))
                .disabled(!store.gatewayConnected || store.busy)

                Toggle("仅允许受保护进程组接入本地网关", isOn: Binding(
                    get: { policy.strictProtectedInbound },
                    set: { val in
                        var updated = policy
                        updated.strictProtectedInbound = val
                        Task { await store.updatePolicy(updated, killMatchingDeny: false) }
                    }
                ))
                .disabled(!store.gatewayConnected || store.busy)
            }
            .font(.callout)
        }
    }

    private var connectionsSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 12) {
                Text("连接流记录（最近 \(filteredFlows.count) 条）")
                    .font(.system(size: 16, weight: .semibold))
                Spacer()
                Toggle("仅看已拦截", isOn: $showBlockedOnly)
                    .controlSize(.small)
                TextField("搜索域名 / 应用 / 进程…", text: $searchText)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 220)
            }

            if filteredFlows.isEmpty {
                Text("暂无匹配的连接记录。使用内置 Airlock 纯 Rust 安全内核联网后，每次连接都会在此实时显示。")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 8)
            } else {
                VStack(spacing: 0) {
                    ForEach(Array(filteredFlows.prefix(80).enumerated()), id: \.element.id) { idx, flow in
                        if idx > 0 { Divider() }
                        flowRow(flow)
                    }
                }
            }
        }
    }

    private func flowRow(_ flow: TrafficFlowRecord) -> some View {
        HStack(alignment: .center, spacing: 12) {
            Image(systemName: flow.appTag.symbol)
                .font(.system(size: 14))
                .foregroundStyle(flow.isBlocked ? Color.orange : TrafficInk.accent(scheme))
                .frame(width: 22)

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 8) {
                    Text("\(flow.host):\(flow.port)")
                        .font(.system(size: 13, weight: .medium, design: .monospaced))
                        .lineLimit(1)
                    if let sni = flow.sni, !sni.isEmpty, sni.lowercased() != flow.host.lowercased() {
                        Text("SNI: \(sni)")
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(.orange)
                    }
                    Text(flow.verdictLabel)
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(flow.isBlocked ? Color.orange : (flow.isActive ? TrafficInk.accent(scheme) : .secondary))
                }

                HStack(spacing: 10) {
                    Text(flow.pid > 0 ? "\(flow.appTag.label) (\(flow.exeName) #\(flow.pid))" : flow.appTag.label)
                    Text("·")
                    Text(flow.node.isEmpty ? flow.`protocol` : "\(flow.node) (\(flow.`protocol`))")
                    if let rtt = flow.rttMs {
                        Text("· \(rtt) ms")
                    }
                    Text("· ↑\(formatBytes(flow.bytesUp)) ↓\(formatBytes(flow.bytesDown))")
                    if !flow.reason.isEmpty && flow.isBlocked {
                        Text("· \(flow.reason)")
                            .foregroundStyle(.orange)
                    }
                }
                .font(.system(size: 11))
                .foregroundStyle(.secondary)
                .monospacedDigit()
                .lineLimit(1)
            }

            Spacer(minLength: 8)

            if flow.isActive {
                Button("断开", role: .destructive) {
                    Task { await store.killFlow(flow.flowId) }
                }
                .controlSize(.small)
                .disabled(!store.gatewayConnected)
            }

            if !flow.host.isEmpty && flow.host != "<inbound>" && !flow.host.hasPrefix("external:") {
                Button("阻断域名") {
                    Task { await store.quickAddRule(pattern: flow.host, action: .deny, switchToDenyIfObserve: true) }
                }
                .controlSize(.small)
                .disabled(!store.gatewayConnected || store.busy)
            }
        }
        .padding(.vertical, 8)
    }

    private var rulesSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("域名放行 / 阻断规则（\(store.snapshot.policy.rules.count) 条）")
                .font(.system(size: 16, weight: .semibold))

            HStack(spacing: 10) {
                TextField("输入域名或通配符，例如 *.telemetry.example.com", text: $newRulePattern)
                    .textFieldStyle(.roundedBorder)
                    .frame(maxWidth: 360)
                Picker("动作", selection: $newRuleAction) {
                    ForEach(TrafficRuleAction.allCases) { act in
                        Text(act.label).tag(act)
                    }
                }
                .labelsHidden()
                .frame(width: 96)
                Button("添加规则") {
                    guard store.gatewayConnected else { return }
                    let pat = newRulePattern
                    newRulePattern = ""
                    Task { await store.quickAddRule(pattern: pat, action: newRuleAction, switchToDenyIfObserve: true) }
                }
                .buttonStyle(.borderedProminent)
                .disabled(!store.gatewayConnected || newRulePattern.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || store.busy)
            }

            VStack(spacing: 0) {
                ForEach(Array(store.snapshot.policy.rules.enumerated()), id: \.element.id) { idx, rule in
                    if idx > 0 { Divider() }
                    HStack(spacing: 12) {
                        Text(rule.action.label)
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(rule.action == .deny ? Color.orange : TrafficInk.accent(scheme))
                            .frame(width: 40, alignment: .leading)
                        Text(rule.pattern)
                            .font(.system(size: 13, design: .monospaced))
                        if let note = rule.note, !note.isEmpty {
                            Text(note)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        if rule.builtin {
                            Text("预设")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("删除", role: .destructive) {
                            Task { await store.removeRule(id: rule.id) }
                        }
                        .controlSize(.small)
                        .disabled(!store.gatewayConnected || store.busy)
                    }
                    .padding(.vertical, 7)
                }
            }
        }
    }

    private func metricBox(_ title: String, value: String, accent: Bool = false, warn: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.caption)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.system(size: 19, weight: .semibold, design: .rounded))
                .monospacedDigit()
                .foregroundStyle(warn ? Color.orange : (accent ? TrafficInk.accent(scheme) : Color.primary))
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func formatBytes(_ bytes: UInt64) -> String {
        if bytes < 1024 { return "\(bytes) B" }
        if bytes < 1_048_576 { return String(format: "%.1f KB", Double(bytes) / 1024.0) }
        if bytes < 1_073_741_824 { return String(format: "%.1f MB", Double(bytes) / 1_048_576.0) }
        return String(format: "%.2f GB", Double(bytes) / 1_073_741_824.0)
    }
}
