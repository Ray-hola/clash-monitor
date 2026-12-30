import SwiftUI
import AppKit

// MARK: - Palette (Matches ConsoleView.swift Ink)

private enum SlotsInk {
    static let teal = Color(red: 0.02, green: 0.51, blue: 0.45)
    static let mint = Color(red: 0.36, green: 0.95, blue: 0.77)
    static func accent(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? mint : Color(red: 0, green: 0.41, blue: 0.36)
    }
}

// MARK: - SlotsAndHygieneStore (Zero-Secret State & RPC Driver)

@MainActor final class SlotsAndHygieneStore: ObservableObject {
    @Published var gatewayConnected: Bool = false
    @Published var loading: Bool = false
    @Published var busy: Bool = false
    @Published var feedback: String? = nil
    @Published var feedbackIsError: Bool = false

    // Slots & OS Isolation
    @Published var slots: [SlotSummaryDTO] = []
    @Published var maxSlots: Int = 32
    @Published var isolationMode: String = ""
    @Published var isolationCapabilities: OsIsolationCapabilitiesDTO? = nil
    @Published var availableNodes: [CoreNodeSummaryDTO] = []
    @Published var availablePacks: [PolicyPackDescriptorDTO] = []

    // Egress Pinning
    @Published var pinScopeSlotId: String = "" // empty == global
    @Published var pinConfigured: Bool = false
    @Published var egressPolicy: EgressPinPolicyDTO = .empty

    // IP Hygiene & Geo-Recovery
    @Published var hygieneConfig: HygieneConfigDTO? = nil
    @Published var hygieneRecords: [IpHygieneRecordDTO] = []
    @Published var honestDisclaimer: String = ""
    @Published var lastProbeResult: IpHygieneProbeGeoDriftResultDTO? = nil

    var rpcHandler: ((String, [String: Any]) async throws -> [String: Any])?

    func setConnected(_ connected: Bool) {
        gatewayConnected = connected
        if connected {
            Task { await refreshAll() }
        } else {
            loading = false
            busy = false
        }
    }

    private func invokeDecoded<T: Decodable>(
        _ type: T.Type,
        action: String,
        payload: [String: Any] = [:]
    ) async throws -> T {
        guard gatewayConnected, let handler = rpcHandler else {
            throw ControlSocketError.notConnected
        }
        let dict = try await handler(action, payload)
        let data = try JSONSerialization.data(withJSONObject: dict, options: [])
        return try JSONDecoder().decode(T.self, from: data)
    }

    private func encodeDict<T: Encodable>(_ value: T) throws -> [String: Any] {
        let data = try JSONEncoder().encode(value)
        guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw ControlSocketError.invalidPayload("无法编码请求参数")
        }
        return obj
    }

    private func setStatus(_ msg: String, isError: Bool = false) {
        feedback = msg
        feedbackIsError = isError
    }

    func refreshAll() async {
        guard gatewayConnected, !loading else { return }
        loading = true
        defer { loading = false }
        await refreshSlots()
        await refreshAuxiliaryCatalog()
        await refreshEgressPin(slotId: pinScopeSlotId.isEmpty ? nil : pinScopeSlotId)
        await refreshHygiene()
    }

    func refreshSlots() async {
        guard gatewayConnected else { return }
        do {
            let res = try await invokeDecoded(SlotsListResultDTO.self, action: "slots.list")
            slots = res.slots
            maxSlots = res.maxSlots
            isolationMode = res.isolationMode
            isolationCapabilities = res.isolationCapabilities
        } catch is CancellationError {
            return
        } catch {
            setStatus("读取槽位列表失败：\(error.localizedDescription)", isError: true)
        }
    }

    func refreshAuxiliaryCatalog() async {
        guard gatewayConnected else { return }
        if let chains = try? await invokeDecoded(ChainListResultDTO.self, action: "chain.list") {
            availableNodes = chains.nodes
        }
        if let packs = try? await invokeDecoded(PolicyPacksListResultDTO.self, action: "policy_packs.list") {
            availablePacks = packs.packs
        }
    }

    func createOrUpdateSlot(
        isEdit: Bool,
        config: SlotConfigDTO,
        egressIp: String?
    ) async -> Bool {
        guard gatewayConnected, !busy else { return false }
        busy = true
        defer { busy = false }
        do {
            var payload: [String: Any] = ["config": try encodeDict(config)]
            if let egressIp, !egressIp.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                payload["egress_ip"] = egressIp.trimmingCharacters(in: .whitespacesAndNewlines)
            }
            let action = isEdit ? "slots.update" : "slots.create"
            let res = try await invokeDecoded(SlotSingleResultDTO.self, action: action, payload: payload)
            setStatus(isEdit ? "已更新槽位「\(res.slot.name)」。" : "已创建槽位「\(res.slot.name)」。")
            await refreshSlots()
            return true
        } catch {
            setStatus("\(isEdit ? "更新" : "创建")槽位失败：\(error.localizedDescription)", isError: true)
            return false
        }
    }

    func startSlot(_ slotId: String, egressIp: String? = nil) async {
        guard gatewayConnected, !busy else { return }
        busy = true
        defer { busy = false }
        do {
            var payload: [String: Any] = ["slot_id": slotId]
            if let egressIp, !egressIp.isEmpty { payload["egress_ip"] = egressIp }
            let res = try await invokeDecoded(SlotSingleResultDTO.self, action: "slots.start", payload: payload)
            setStatus("槽位「\(res.slot.name)」已启动（\(res.slot.effectivePortLabel)）。")
            await refreshSlots()
        } catch {
            setStatus("启动槽位失败：\(error.localizedDescription)", isError: true)
        }
    }

    func stopSlot(_ slotId: String, reason: String = "用户手动停止") async {
        guard gatewayConnected, !busy else { return }
        busy = true
        defer { busy = false }
        do {
            let res = try await invokeDecoded(
                SlotSingleResultDTO.self,
                action: "slots.stop",
                payload: ["slot_id": slotId, "reason": reason]
            )
            setStatus("槽位「\(res.slot.name)」已停止。")
            await refreshSlots()
        } catch {
            setStatus("停止槽位失败：\(error.localizedDescription)", isError: true)
        }
    }

    func revokeSlot(_ slotId: String, reason: String = "用户触发瞬时熔断") async {
        guard gatewayConnected, !busy else { return }
        busy = true
        defer { busy = false }
        do {
            let res = try await invokeDecoded(
                SlotSingleResultDTO.self,
                action: "slots.revoke",
                payload: ["slot_id": slotId, "reason": reason]
            )
            setStatus("已瞬时熔断槽位「\(res.slot.name)」，活跃连接已全部切断。")
            await refreshSlots()
        } catch {
            setStatus("熔断槽位失败：\(error.localizedDescription)", isError: true)
        }
    }

    func deleteSlot(_ slotId: String) async {
        guard gatewayConnected, !busy else { return }
        busy = true
        defer { busy = false }
        do {
            let res = try await invokeDecoded(
                SlotsDeleteResultDTO.self,
                action: "slots.delete",
                payload: ["slot_id": slotId]
            )
            if res.deleted {
                setStatus("已删除槽位 \(res.slotId)。")
            }
            if pinScopeSlotId == slotId {
                pinScopeSlotId = ""
            }
            await refreshSlots()
        } catch {
            setStatus("删除槽位失败：\(error.localizedDescription)", isError: true)
        }
    }

    func fetchBrowserPolicy(slotId: String) async -> BrowserIntegrationBundleDTO? {
        guard gatewayConnected else { return nil }
        do {
            let res = try await invokeDecoded(
                SlotsBrowserPolicyResultDTO.self,
                action: "slots.browser_policy",
                payload: ["slot_id": slotId]
            )
            return res.bundle
        } catch {
            setStatus("获取浏览器接入配置失败：\(error.localizedDescription)", isError: true)
            return nil
        }
    }

    // MARK: Egress Pinning

    func refreshEgressPin(slotId: String?) async {
        guard gatewayConnected else { return }
        do {
            var payload: [String: Any] = [:]
            if let slotId, !slotId.isEmpty { payload["slot_id"] = slotId }
            let res = try await invokeDecoded(EgressPinGetResultDTO.self, action: "egress.pin_get", payload: payload)
            pinConfigured = res.configured
            egressPolicy = res.policy
        } catch is CancellationError {
            return
        } catch {
            setStatus("读取出口钉扎策略失败：\(error.localizedDescription)", isError: true)
        }
    }

    func saveEgressPin(policy: EgressPinPolicyDTO, slotId: String?) async {
        guard gatewayConnected, !busy else { return }
        busy = true
        defer { busy = false }
        do {
            var payload: [String: Any] = ["policy": try encodeDict(policy)]
            if let slotId, !slotId.isEmpty { payload["slot_id"] = slotId }
            let res = try await invokeDecoded(EgressPinSetResultDTO.self, action: "egress.pin_set", payload: payload)
            pinConfigured = true
            egressPolicy = res.policy
            let scopeLabel = (slotId?.isEmpty == false) ? "槽位 \(slotId!)" : "全局默认"
            setStatus("已保存\(scopeLabel)的出口钉扎策略。")
            await refreshSlots()
        } catch {
            setStatus("保存出口钉扎策略失败：\(error.localizedDescription)", isError: true)
        }
    }

    // MARK: IP Hygiene & Geo-Recovery

    func refreshHygiene(ip: String? = nil) async {
        guard gatewayConnected else { return }
        do {
            var payload: [String: Any] = [:]
            if let ip, !ip.isEmpty { payload["ip"] = ip }
            let res = try await invokeDecoded(IpHygieneListResultDTO.self, action: "ip_hygiene.list", payload: payload)
            hygieneConfig = res.config
            hygieneRecords = res.records
            honestDisclaimer = res.honestDisclaimer
        } catch is CancellationError {
            return
        } catch {
            setStatus("读取 IP 养护台账失败：\(error.localizedDescription)", isError: true)
        }
    }

    func probeGeoDrift(slotId: String?, expectedCountry: String?, proxyPort: UInt16?) async {
        guard gatewayConnected, !busy else { return }
        busy = true
        defer { busy = false }
        do {
            var payload: [String: Any] = [:]
            if let slotId, !slotId.isEmpty { payload["slot_id"] = slotId }
            if let expectedCountry, !expectedCountry.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                payload["expected_country"] = expectedCountry.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
            }
            if let proxyPort, proxyPort > 0 { payload["proxy_port"] = proxyPort }
            let res = try await invokeDecoded(
                IpHygieneProbeGeoDriftResultDTO.self,
                action: "ip_hygiene.probe_geo_drift",
                payload: payload
            )
            lastProbeResult = res
            if !res.available {
                setStatus("Geo-Drift 探针不可用：\(res.error ?? "未检测到 cfc-checks 组件，不会伪造健康结论。")", isError: true)
            } else if !res.ok {
                setStatus("Geo-Drift 探测失败：\(res.error ?? res.status)", isError: true)
            } else if res.driftDetected == true {
                setStatus("检测到区域漂移（送中风险），已更新 IP 养护台账。", isError: true)
            } else {
                setStatus("Geo-Drift 探测完成，未发现明显区域漂移。")
            }
            await refreshHygiene()
        } catch {
            setStatus("触发 Geo-Drift 探测失败：\(error.localizedDescription)", isError: true)
        }
    }

    func quarantineIP(ip: String, reason: String, cooldownDays: UInt32?) async -> Bool {
        guard gatewayConnected, !busy else { return false }
        busy = true
        defer { busy = false }
        do {
            var payload: [String: Any] = ["ip": ip, "reason": reason]
            if let cooldownDays, cooldownDays > 0 { payload["cooldown_days"] = cooldownDays }
            _ = try await invokeDecoded(IpHygieneRecordResultDTO.self, action: "ip_hygiene.quarantine", payload: payload)
            setStatus("已将 \(ip) 移入隔离冷却。")
            await refreshHygiene()
            return true
        } catch {
            setStatus("隔离 IP 失败：\(error.localizedDescription)", isError: true)
            return false
        }
    }

    func releaseQuarantine(ip: String) async {
        guard gatewayConnected, !busy else { return }
        busy = true
        defer { busy = false }
        do {
            let res = try await invokeDecoded(
                IpHygieneRecordResultDTO.self,
                action: "ip_hygiene.release_quarantine",
                payload: ["ip": ip]
            )
            setStatus("已将 \(res.record.ip) 解除隔离（当前状态：\(res.record.state.displayName)）。")
            await refreshHygiene()
        } catch {
            setStatus("解除隔离失败：\(error.localizedDescription)", isError: true)
        }
    }

    func fetchCorrectionDossier(ip: String, expectedCountry: String, expectedCity: String?) async -> GeoCorrectionDossierDTO? {
        guard gatewayConnected else { return nil }
        do {
            var payload: [String: Any] = ["ip": ip, "expected_country": expectedCountry]
            if let expectedCity, !expectedCity.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                payload["expected_city"] = expectedCity.trimmingCharacters(in: .whitespacesAndNewlines)
            }
            let res = try await invokeDecoded(
                IpHygieneCorrectionDossierResultDTO.self,
                action: "ip_hygiene.correction_dossier",
                payload: payload
            )
            return res.dossier
        } catch {
            setStatus("生成官方纠偏报告失败：\(error.localizedDescription)", isError: true)
            return nil
        }
    }

    func recordSubmission(ip: String, provider: String, referenceNote: String) async -> Bool {
        guard gatewayConnected, !busy else { return false }
        busy = true
        defer { busy = false }
        do {
            _ = try await invokeDecoded(
                IpHygieneRecordResultDTO.self,
                action: "ip_hygiene.record_submission",
                payload: ["ip": ip, "provider": provider, "reference_note": referenceNote]
            )
            setStatus("已登记 \(ip) 向 \(provider) 的纠偏提交记录。")
            await refreshHygiene()
            return true
        } catch {
            setStatus("登记提交记录失败：\(error.localizedDescription)", isError: true)
            return false
        }
    }
}

// MARK: - Main View

struct SlotsAndHygieneView: View {
    private enum SectionTab: String, CaseIterable, Identifiable {
        case slots = "隔离槽位"
        case egress = "出口钉扎"
        case hygiene = "IP 养护与防送中"
        case osMatrix = "OS 隔离能力"
        var id: String { rawValue }
    }

    @ObservedObject var store: SlotsAndHygieneStore
    @Environment(\.colorScheme) private var scheme
    @State private var selectedTab: SectionTab = .slots

    // Slot sheets & confirmations
    @State private var editingSlot: SlotEditorState? = nil
    @State private var browserPolicyBundle: BrowserIntegrationBundleDTO? = nil
    @State private var confirmRevokeSlot: SlotSummaryDTO? = nil
    @State private var confirmDeleteSlot: SlotSummaryDTO? = nil

    // Hygiene sheets & probe state (lifted so running slots can trigger one-click Geo-Drift probe)
    @State private var probeSlotId: String = ""
    @State private var probeExpectedCountry: String = "US"
    @State private var quarantineTargetIP: String? = nil
    @State private var dossierResult: GeoCorrectionDossierDTO? = nil
    @State private var submissionTargetIP: String? = nil

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                headerBar
                Picker("功能分区", selection: $selectedTab) {
                    ForEach(SectionTab.allCases) { tab in
                        Text(tab.rawValue).tag(tab)
                    }
                }
                .pickerStyle(.segmented)
                .frame(maxWidth: 520)

                if let msg = store.feedback, !msg.isEmpty {
                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        Image(systemName: store.feedbackIsError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                            .foregroundStyle(store.feedbackIsError ? Color.orange : SlotsInk.accent(scheme))
                        Text(msg)
                            .font(.callout)
                            .foregroundStyle(store.feedbackIsError ? Color.orange : .primary)
                            .fixedSize(horizontal: false, vertical: true)
                            .textSelection(.enabled)
                        Spacer()
                        Button("关闭") { store.feedback = nil }
                            .buttonStyle(.plain)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                switch selectedTab {
                case .slots:
                    SlotsSectionView(
                        store: store,
                        onCreate: { editingSlot = SlotEditorState(existing: nil) },
                        onEdit: { slot in editingSlot = SlotEditorState(existing: slot) },
                        onOpenBrowserPolicy: { slot in
                            Task {
                                if let bundle = await store.fetchBrowserPolicy(slotId: slot.slotId) {
                                    browserPolicyBundle = bundle
                                }
                            }
                        },
                        onProbeGeoDrift: { slot in
                            probeSlotId = slot.slotId
                            selectedTab = .hygiene
                            Task {
                                await store.probeGeoDrift(
                                    slotId: slot.slotId,
                                    expectedCountry: probeExpectedCountry,
                                    proxyPort: nil
                                )
                            }
                        },
                        onConfirmRevoke: { confirmRevokeSlot = $0 },
                        onConfirmDelete: { confirmDeleteSlot = $0 }
                    )
                case .egress:
                    EgressPinSectionView(store: store)
                case .hygiene:
                    IpHygieneSectionView(
                        store: store,
                        probeSlotId: $probeSlotId,
                        probeExpectedCountry: $probeExpectedCountry,
                        onQuarantine: { ip in quarantineTargetIP = ip },
                        onOpenDossier: { rec in
                            let country = rec.expectedCountry ?? rec.lastObservedCountry ?? "US"
                            Task {
                                if let dossier = await store.fetchCorrectionDossier(
                                    ip: rec.ip,
                                    expectedCountry: country,
                                    expectedCity: nil
                                ) {
                                    dossierResult = dossier
                                }
                            }
                        },
                        onRecordSubmission: { ip in submissionTargetIP = ip }
                    )
                case .osMatrix:
                    OsIsolationMatrixView(store: store)
                }
            }
            .frame(maxWidth: 1040, alignment: .leading)
            .padding(.horizontal, 34)
            .padding(.top, 18)
            .padding(.bottom, 32)
            .frame(maxWidth: .infinity)
        }
        .onAppear {
            Task { await store.refreshAll() }
        }
        .sheet(item: $editingSlot) { state in
            SlotEditorSheet(store: store, initial: state)
        }
        .sheet(item: Binding(
            get: { browserPolicyBundle.map { IdentifiableBundle(bundle: $0) } },
            set: { browserPolicyBundle = $0?.bundle }
        )) { wrapper in
            BrowserIntegrationSheet(bundle: wrapper.bundle)
        }
        .sheet(item: Binding(
            get: { quarantineTargetIP.map { IdentifiableString(value: $0) } },
            set: { quarantineTargetIP = $0?.value }
        )) { wrapper in
            QuarantineSheet(store: store, initialIP: wrapper.value)
        }
        .sheet(item: Binding(
            get: { dossierResult.map { IdentifiableDossier(dossier: $0) } },
            set: { dossierResult = $0?.dossier }
        )) { wrapper in
            GeoCorrectionDossierSheet(dossier: wrapper.dossier)
        }
        .sheet(item: Binding(
            get: { submissionTargetIP.map { IdentifiableString(value: $0) } },
            set: { submissionTargetIP = $0?.value }
        )) { wrapper in
            RecordSubmissionSheet(store: store, initialIP: wrapper.value)
        }
        .confirmationDialog(
            "瞬时熔断槽位？",
            isPresented: Binding(
                get: { confirmRevokeSlot != nil },
                set: { if !$0 { confirmRevokeSlot = nil } }
            ),
            titleVisibility: .visible
        ) {
            if let slot = confirmRevokeSlot {
                Button("立即熔断", role: .destructive) {
                    confirmRevokeSlot = nil
                    Task { await store.revokeSlot(slot.slotId) }
                }
            }
            Button("取消", role: .cancel) { confirmRevokeSlot = nil }
        } message: {
            if let slot = confirmRevokeSlot {
                Text("将立即切断槽位「\(slot.name)」(\(slot.slotId)) 的所有活跃连接并提升熔断代次。其他槽位保持正常运行不受影响。")
            }
        }
        .confirmationDialog(
            "删除隔离槽位？",
            isPresented: Binding(
                get: { confirmDeleteSlot != nil },
                set: { if !$0 { confirmDeleteSlot = nil } }
            ),
            titleVisibility: .visible
        ) {
            if let slot = confirmDeleteSlot {
                Button("确认删除", role: .destructive) {
                    confirmDeleteSlot = nil
                    Task { await store.deleteSlot(slot.slotId) }
                }
            }
            Button("取消", role: .cancel) { confirmDeleteSlot = nil }
        } message: {
            if let slot = confirmDeleteSlot {
                Text("将停止并永久移除槽位「\(slot.name)」(\(slot.slotId)) 及其本地配置（不会影响其他槽位或节点配置）。")
            }
        }
    }

    private var headerBar: some View {
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                Text("多槽位隔离与 IP 养护")
                    .font(.system(size: 16, weight: .semibold))
                Text("支持最多 \(store.maxSlots) 个独立回环代理槽位（独立监听、独立 Gate 熔断、零明文凭据导出），配合出口钉扎与 IP 养护防送中台账。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            if !store.isolationMode.isEmpty {
                Text(store.isolationMode)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(Color.secondary.opacity(0.12), in: Capsule())
            }
            if store.loading || store.busy {
                ProgressView().controlSize(.small)
            }
            Button("刷新") {
                Task { await store.refreshAll() }
            }
            .controlSize(.small)
            .disabled(!store.gatewayConnected || store.loading)
        }
    }
}

// MARK: - Section 1: Multi-Slot List

private struct SlotsSectionView: View {
    @ObservedObject var store: SlotsAndHygieneStore
    @Environment(\.colorScheme) private var scheme
    let onCreate: () -> Void
    let onEdit: (SlotSummaryDTO) -> Void
    let onOpenBrowserPolicy: (SlotSummaryDTO) -> Void
    let onProbeGeoDrift: (SlotSummaryDTO) -> Void
    let onConfirmRevoke: (SlotSummaryDTO) -> Void
    let onConfirmDelete: (SlotSummaryDTO) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text("隔离槽位（\(store.slots.count) / \(store.maxSlots)）")
                    .font(.system(size: 15, weight: .semibold))
                Spacer()
                Button("新建槽位…") { onCreate() }
                    .buttonStyle(.borderedProminent)
                    .disabled(!store.gatewayConnected || store.busy || store.slots.count >= store.maxSlots)
            }

            if store.slots.isEmpty {
                Text(store.gatewayConnected
                     ? "暂无隔离槽位。点击「新建槽位…」为不同店铺、AI 账号或指纹浏览器创建独立 127.0.0.1 回环出口。"
                     : "尚未连接到网关，请等待控制通道就绪。")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 12)
            } else {
                VStack(spacing: 0) {
                    ForEach(Array(store.slots.enumerated()), id: \.element.id) { idx, slot in
                        if idx > 0 { Divider() }
                        slotRow(slot)
                    }
                }
            }
        }
    }

    private func slotRow(_ slot: SlotSummaryDTO) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 10) {
                Circle()
                    .fill(statusColor(slot.status))
                    .frame(width: 8, height: 8)
                Text(slot.name)
                    .font(.system(size: 14, weight: .semibold))
                Text(slot.slotId)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(.secondary)
                tierBadge(slot.tier)
                Text(slot.status.displayName)
                    .font(.system(size: 11, weight: .medium))
                    .foregroundStyle(statusColor(slot.status))
                if slot.passwordConfigured {
                    Text("已设鉴权")
                        .font(.system(size: 10, weight: .medium))
                        .foregroundStyle(SlotsInk.accent(scheme))
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(SlotsInk.teal.opacity(0.14), in: Capsule())
                }
                Spacer()
                Text(slot.effectivePortLabel)
                    .font(.system(size: 12, design: .monospaced))
                    .textSelection(.enabled)
            }

            HStack(spacing: 12) {
                Text("绑定: \(slot.nodeOrChainId ?? "默认出口")")
                Text("· 策略包: \(slot.policyPackId)")
                Text("· 防定位: \(slot.antiLocationLevel.displayName)")
                Text("· 活跃流: \(slot.activeFlows)")
                Text("· ↑\(formatBytes(slot.bytesUp)) ↓\(formatBytes(slot.bytesDown))")
                if let err = slot.lastError, !err.isEmpty {
                    Text("· \(err)").foregroundStyle(.orange)
                }
            }
            .font(.system(size: 11))
            .foregroundStyle(.secondary)
            .monospacedDigit()
            .lineLimit(1)

            HStack(spacing: 8) {
                if slot.status == .running {
                    Button("停止") { Task { await store.stopSlot(slot.slotId) } }
                        .controlSize(.small)
                        .disabled(!store.gatewayConnected || store.busy)
                    Button("瞬时熔断", role: .destructive) { onConfirmRevoke(slot) }
                        .controlSize(.small)
                        .disabled(!store.gatewayConnected || store.busy)
                } else {
                    Button("启动") { Task { await store.startSlot(slot.slotId) } }
                        .controlSize(.small)
                        .buttonStyle(.borderedProminent)
                        .disabled(!store.gatewayConnected || store.busy)
                }
                Button("指纹浏览器接入配置") { onOpenBrowserPolicy(slot) }
                    .controlSize(.small)
                    .disabled(!store.gatewayConnected)
                if slot.status == .running {
                    Button("测送中") { onProbeGeoDrift(slot) }
                        .controlSize(.small)
                        .disabled(!store.gatewayConnected || store.busy)
                }
                Button("编辑") { onEdit(slot) }
                    .controlSize(.small)
                    .disabled(!store.gatewayConnected || store.busy)
                Spacer()
                Button("删除", role: .destructive) { onConfirmDelete(slot) }
                    .controlSize(.small)
                    .disabled(!store.gatewayConnected || store.busy)
            }
        }
        .padding(.vertical, 10)
    }

    private func tierBadge(_ tier: SlotTierKind) -> some View {
        let color: Color = {
            switch tier {
            case .highRiskClean: return SlotsInk.accent(scheme)
            case .standard: return .secondary
            case .quarantine: return .orange
            }
        }()
        return Text(tier.displayName)
            .font(.system(size: 10, weight: .semibold))
            .foregroundStyle(color)
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(color.opacity(0.14), in: Capsule())
    }

    private func statusColor(_ status: SlotStatusKind) -> Color {
        switch status {
        case .running: return SlotsInk.accent(scheme)
        case .stopped: return .secondary
        case .revoked, .error: return .orange
        }
    }
}

// MARK: - Section 2: Egress Pinning

private struct EgressPinSectionView: View {
    @ObservedObject var store: SlotsAndHygieneStore

    @State private var exactIpsText = ""
    @State private var cidrsText = ""
    @State private var asnsText = ""
    @State private var allowedCountriesText = ""
    @State private var blockedCountriesText = ""
    @State private var allowedCitiesText = ""
    @State private var expectedGoogleCountriesText = ""
    @State private var forbidDatacenter = false
    @State private var requireDnsCountryMatch = false
    @State private var requireGoogleGeoMatch = false
    @State private var failClosed = true

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text("出口钉扎（Egress Pinning）")
                    .font(.system(size: 15, weight: .semibold))
                Spacer()
                Picker("作用域", selection: $store.pinScopeSlotId) {
                    Text("全局默认").tag("")
                    ForEach(store.slots) { slot in
                        Text("槽位 · \(slot.name) (\(slot.slotId))").tag(slot.slotId)
                    }
                }
                .frame(maxWidth: 260)
                .onChange(of: store.pinScopeSlotId) { next in
                    Task { await store.refreshEgressPin(slotId: next.isEmpty ? nil : next) }
                }
                Button("刷新") {
                    Task { await store.refreshEgressPin(slotId: store.pinScopeSlotId.isEmpty ? nil : store.pinScopeSlotId) }
                }
                .controlSize(.small)
            }

            Text(store.pinConfigured
                 ? "当前作用域已配置出口钉扎策略。任何缺失属性在 fail-closed 模式下都会阻断放行。"
                 : "当前作用域尚未保存自定义钉扎策略，以下为默认值。")
                .font(.caption)
                .foregroundStyle(.secondary)

            Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 10) {
                GridRow {
                    Text("精确 IP（逗号分隔）").font(.callout).foregroundStyle(.secondary).frame(width: 170, alignment: .leading)
                    TextField("例如 203.0.113.10, 198.51.100.2", text: $exactIpsText).textFieldStyle(.roundedBorder)
                }
                GridRow {
                    Text("允许 CIDR").font(.callout).foregroundStyle(.secondary)
                    TextField("例如 203.0.113.0/24", text: $cidrsText).textFieldStyle(.roundedBorder)
                }
                GridRow {
                    Text("允许 ASN").font(.callout).foregroundStyle(.secondary)
                    TextField("例如 AS13335, AS7922", text: $asnsText).textFieldStyle(.roundedBorder)
                }
                GridRow {
                    Text("允许国家 (ISO-2)").font(.callout).foregroundStyle(.secondary)
                    TextField("例如 US, JP, GB", text: $allowedCountriesText).textFieldStyle(.roundedBorder)
                }
                GridRow {
                    Text("禁止国家 (ISO-2)").font(.callout).foregroundStyle(.secondary)
                    TextField("例如 CN, HK", text: $blockedCountriesText).textFieldStyle(.roundedBorder)
                }
                GridRow {
                    Text("允许城市").font(.callout).foregroundStyle(.secondary)
                    TextField("例如 Los Angeles, Tokyo", text: $allowedCitiesText).textFieldStyle(.roundedBorder)
                }
                GridRow {
                    Text("预期 Google 地区").font(.callout).foregroundStyle(.secondary)
                    TextField("例如 US", text: $expectedGoogleCountriesText).textFieldStyle(.roundedBorder)
                }
            }

            VStack(alignment: .leading, spacing: 8) {
                Toggle("禁止机房 / 数据中心 IP（forbid_datacenter）", isOn: $forbidDatacenter)
                Toggle("要求 DNS 解析国家与出口国家一致（require_dns_country_match）", isOn: $requireDnsCountryMatch)
                Toggle("要求 Google 归属地与预期一致（require_google_geo_match）", isOn: $requireGoogleGeoMatch)
                Toggle("缺失关键探测数据时失败闭锁（fail_closed）", isOn: $failClosed)
            }
            .font(.callout)
            .padding(.top, 4)

            HStack {
                Button("保存钉扎策略") {
                    let policy = EgressPinPolicyDTO(
                        exactIps: splitCSV(exactIpsText),
                        allowedCidrs: splitCSV(cidrsText),
                        allowedAsns: splitCSV(asnsText),
                        allowedCountries: splitCSV(allowedCountriesText).map { $0.uppercased() },
                        blockedCountries: splitCSV(blockedCountriesText).map { $0.uppercased() },
                        allowedCities: splitCSV(allowedCitiesText),
                        forbidDatacenter: forbidDatacenter,
                        requireDnsCountryMatch: requireDnsCountryMatch,
                        requireGoogleGeoMatch: requireGoogleGeoMatch,
                        expectedGoogleCountries: splitCSV(expectedGoogleCountriesText).map { $0.uppercased() },
                        failClosed: failClosed
                    )
                    Task {
                        await store.saveEgressPin(
                            policy: policy,
                            slotId: store.pinScopeSlotId.isEmpty ? nil : store.pinScopeSlotId
                        )
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(!store.gatewayConnected || store.busy)
                Spacer()
            }
            .padding(.top, 6)
        }
        .onAppear { syncFromStore(store.egressPolicy) }
        .onChange(of: store.egressPolicy) { syncFromStore($0) }
    }

    private func syncFromStore(_ p: EgressPinPolicyDTO) {
        exactIpsText = p.exactIps.joined(separator: ", ")
        cidrsText = p.allowedCidrs.joined(separator: ", ")
        asnsText = p.allowedAsns.joined(separator: ", ")
        allowedCountriesText = p.allowedCountries.joined(separator: ", ")
        blockedCountriesText = p.blockedCountries.joined(separator: ", ")
        allowedCitiesText = p.allowedCities.joined(separator: ", ")
        expectedGoogleCountriesText = p.expectedGoogleCountries.joined(separator: ", ")
        forbidDatacenter = p.forbidDatacenter
        requireDnsCountryMatch = p.requireDnsCountryMatch
        requireGoogleGeoMatch = p.requireGoogleGeoMatch
        failClosed = p.failClosed
    }
}

// MARK: - Section 3: IP Hygiene & Geo-Recovery

private struct IpHygieneSectionView: View {
    @ObservedObject var store: SlotsAndHygieneStore
    @Environment(\.colorScheme) private var scheme
    @Binding var probeSlotId: String
    @Binding var probeExpectedCountry: String
    let onQuarantine: (String) -> Void
    let onOpenDossier: (IpHygieneRecordDTO) -> Void
    let onRecordSubmission: (String) -> Void

    @State private var probePortText: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            // Honest disclaimer
            if !store.honestDisclaimer.isEmpty {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "info.circle.fill").foregroundStyle(.secondary)
                    Text(store.honestDisclaimer)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(10)
                .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
            }

            // Probe Geo-Drift trigger bar
            VStack(alignment: .leading, spacing: 8) {
                Text("触发区域漂移（Geo-Drift / 防送中）探测")
                    .font(.system(size: 14, weight: .semibold))
                HStack(spacing: 10) {
                    Picker("槽位", selection: $probeSlotId) {
                        Text("默认出口").tag("")
                        ForEach(store.slots) { slot in
                            Text(slot.name).tag(slot.slotId)
                        }
                    }
                    .labelsHidden()
                    .frame(width: 150)

                    TextField("预期国家 (如 US)", text: $probeExpectedCountry)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 110)

                    TextField("可选端口", text: $probePortText)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 90)

                    Button("执行探测") {
                        let port = UInt16(probePortText.trimmingCharacters(in: .whitespaces))
                        Task {
                            await store.probeGeoDrift(
                                slotId: probeSlotId.isEmpty ? nil : probeSlotId,
                                expectedCountry: probeExpectedCountry,
                                proxyPort: port
                            )
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(!store.gatewayConnected || store.busy)

                    Spacer()

                    Button("手动隔离 IP…") { onQuarantine("") }
                        .controlSize(.small)
                        .disabled(!store.gatewayConnected || store.busy)
                }
            }

            if let probe = store.lastProbeResult {
                let isClean = probe.ok && probe.driftDetected != true && probe.available
                let badgeColor: Color = isClean ? SlotsInk.accent(scheme) : .orange
                let statusLabel: String = {
                    if !probe.available { return "不可用" }
                    if probe.driftDetected == true { return "检测到漂移" }
                    if probe.ok { return "洁净" }
                    return probe.status
                }()
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 8) {
                        Image(systemName: isClean ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                            .foregroundStyle(badgeColor)
                        Text(statusLabel)
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(badgeColor)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(badgeColor.opacity(0.14), in: Capsule())
                        Text("(\(probe.status))")
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(.secondary)
                        Spacer()
                        if probe.driftDetected == true, let rec = probe.record {
                            Button("查看官方纠偏报告") {
                                onOpenDossier(rec)
                            }
                            .controlSize(.small)
                            .buttonStyle(.borderedProminent)
                        }
                    }
                    if let rec = probe.record {
                        HStack(spacing: 14) {
                            Text("出口 IP: \(rec.ip)")
                            Text("观测国家: \(rec.lastObservedCountry ?? "—")")
                            Text("Google 国家/域名: \(rec.lastGoogleCountry ?? "—") / \(rec.lastGoogleDomain ?? "—")")
                            Text("状态: \(rec.state.displayName)")
                        }
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                    }
                    if !probe.available {
                        Text("cfc-checks 探测工具当前不可用，请确认安装包完整性。")
                            .font(.caption)
                            .foregroundStyle(.orange)
                    }
                    if let err = probe.error, !err.isEmpty {
                        Text(err)
                            .font(.caption)
                            .foregroundStyle(.orange)
                            .textSelection(.enabled)
                    }
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(badgeColor.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
            }

            Divider()

            Text("IP 养护台账（\(store.hygieneRecords.count) 条）")
                .font(.system(size: 15, weight: .semibold))

            if store.hygieneRecords.isEmpty {
                Text("暂无 IP 养护记录。执行 Geo-Drift 探测或手动隔离 IP 后，台账会自动跟踪冷却周期与连续洁净复检次数。")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 8)
            } else {
                let threshold = store.hygieneConfig?.recoveryCleanThreshold ?? 2
                VStack(spacing: 0) {
                    ForEach(Array(store.hygieneRecords.enumerated()), id: \.element.id) { idx, rec in
                        if idx > 0 { Divider() }
                        hygieneRow(rec, threshold: threshold)
                    }
                }
            }
        }
    }

    private func hygieneRow(_ rec: IpHygieneRecordDTO, threshold: UInt32) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 10) {
                Text(rec.ip)
                    .font(.system(size: 13, weight: .semibold, design: .monospaced))
                    .textSelection(.enabled)
                Text(rec.state.displayName)
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(stateColor(rec.state))
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background(stateColor(rec.state).opacity(0.14), in: Capsule())
                if let exp = rec.expectedCountry {
                    Text("预期 \(exp)").font(.caption).foregroundStyle(.secondary)
                }
                if let obs = rec.lastObservedCountry {
                    Text("观测 \(obs)").font(.caption).foregroundStyle(.secondary)
                }
                if let g = rec.lastGoogleCountry {
                    Text("Google \(g)").font(.caption).foregroundStyle(g == rec.expectedCountry ? Color.secondary : Color.orange)
                }
                Spacer()
                Text("连续洁净 \(rec.consecutiveCleanChecks)/\(threshold)")
                    .font(.caption)
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
                if rec.driftCount > 0 {
                    Text("漂移 \(rec.driftCount) 次")
                        .font(.caption)
                        .monospacedDigit()
                        .foregroundStyle(.orange)
                }
            }

            HStack(spacing: 10) {
                if let cooldownText = formatCooldownRemaining(untilMs: rec.cooldownUntilUnixMs) {
                    Text("冷却剩余: \(cooldownText)")
                        .foregroundStyle(.orange)
                }
                if let reason = rec.quarantineReason, !reason.isEmpty {
                    Text("原因: \(reason)")
                }
                if !rec.correctionSubmissions.isEmpty {
                    Text("已提交纠偏 \(rec.correctionSubmissions.count) 条")
                        .foregroundStyle(SlotsInk.accent(scheme))
                }
                Spacer()
                if rec.state == .quarantined {
                    Button("解除隔离") { Task { await store.releaseQuarantine(ip: rec.ip) } }
                        .controlSize(.small)
                        .disabled(!store.gatewayConnected || store.busy)
                } else {
                    Button("隔离冷却") { onQuarantine(rec.ip) }
                        .controlSize(.small)
                        .disabled(!store.gatewayConnected || store.busy)
                }
                Button("纠偏报告") { onOpenDossier(rec) }
                    .controlSize(.small)
                    .disabled(!store.gatewayConnected)
                Button("登记提交") { onRecordSubmission(rec.ip) }
                    .controlSize(.small)
                    .disabled(!store.gatewayConnected || store.busy)
            }
            .font(.caption)
            .foregroundStyle(.secondary)
        }
        .padding(.vertical, 9)
    }

    private func stateColor(_ state: IpHealthStateKind) -> Color {
        switch state {
        case .healthy: return SlotsInk.accent(scheme)
        case .unverified, .recoveryPending: return .secondary
        case .geoDrifted, .compromised, .quarantined: return .orange
        }
    }
}

// MARK: - Section 4: OS Isolation Capabilities Matrix

private struct OsIsolationMatrixView: View {
    @ObservedObject var store: SlotsAndHygieneStore
    @Environment(\.colorScheme) private var scheme

    private struct BackendRow: Identifiable {
        let id: String
        let os: String
        let name: String
        let implemented: Bool
        let kernelLockdown: Bool
        let procAttr: Bool
        let binaryCtrl: Bool
        let multiSlotGid: Bool
        let rootReq: Bool
        let note: String
        let isActive: Bool
    }

    private var rows: [BackendRow] {
        var list: [BackendRow] = []
        if let active = store.isolationCapabilities {
            list.append(BackendRow(
                id: active.backendName,
                os: active.os,
                name: active.backendName,
                implemented: active.implemented,
                kernelLockdown: active.kernelEgressLockdown,
                procAttr: active.processAttribution,
                binaryCtrl: active.binaryExecutionControl,
                multiSlotGid: active.multiSlotGroupIsolation,
                rootReq: active.rootRequired,
                note: active.notes,
                isActive: true
            ))
        }
        if store.isolationCapabilities?.backendName != "macos_pf_santa" {
            list.append(BackendRow(
                id: "macos_pf_santa",
                os: "macos",
                name: "MacOsPfSantaBackend",
                implemented: true,
                kernelLockdown: true,
                procAttr: true,
                binaryCtrl: true,
                multiSlotGid: true,
                rootReq: true,
                note: "macOS PF gid-group 出口锁死 + Santa 二进制执行管控 + CMStatus 内核归属（不拦截 root 系统守护进程 mDNSResponder/trustd/ICMP）。",
                isActive: false
            ))
        }
        if store.isolationCapabilities?.backendName != "portable_loopback" {
            list.append(BackendRow(
                id: "portable_loopback",
                os: "cross-platform",
                name: "PortableLoopbackBackend",
                implemented: true,
                kernelLockdown: false,
                procAttr: false,
                binaryCtrl: false,
                multiSlotGid: false,
                rootReq: false,
                note: "零 root 跨平台独立回环端口 + 常量时间代理鉴权，适配指纹浏览器（AdsPower / HubStudio / BitBrowser / Camoufox）。",
                isActive: false
            ))
        }
        list.append(BackendRow(
            id: "windows_wfp",
            os: "windows",
            name: "WindowsWfpBackend (路线图)",
            implemented: false,
            kernelLockdown: false,
            procAttr: false,
            binaryCtrl: false,
            multiSlotGid: false,
            rootReq: true,
            note: "规划中（implemented=false）：未来基于 Windows Filtering Platform (ALE_AUTH_CONNECT_V4/V6) 的内核锁死。当前 Windows 请使用 portable_loopback。",
            isActive: false
        ))
        list.append(BackendRow(
            id: "linux_nftables_cgroup2",
            os: "linux",
            name: "LinuxNftablesCgroupBackend (路线图)",
            implemented: false,
            kernelLockdown: false,
            procAttr: false,
            binaryCtrl: false,
            multiSlotGid: false,
            rootReq: true,
            note: "规划中（implemented=false）：未来基于 nftables socket cgroupv2 的内核隔离。当前 Linux 请使用 portable_loopback。",
            isActive: false
        ))
        return list
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("OS 隔离能力声明（诚实边界矩阵）")
                .font(.system(size: 15, weight: .semibold))
            Text("仅将真实实现并验证的后端标记为可用。未实现的内核后端在绑定时 fail-closed 拒绝，绝不伪造保护等级。")
                .font(.caption)
                .foregroundStyle(.secondary)

            VStack(spacing: 12) {
                ForEach(rows) { row in
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 8) {
                            Text(row.name)
                                .font(.system(size: 13, weight: .semibold, design: .monospaced))
                            Text(row.os)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            if row.isActive {
                                Text("当前启用")
                                    .font(.system(size: 10, weight: .semibold))
                                    .foregroundStyle(SlotsInk.accent(scheme))
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(SlotsInk.teal.opacity(0.16), in: Capsule())
                            }
                            Text(row.implemented ? "已实现" : "未实现（规划中）")
                                .font(.system(size: 10, weight: .semibold))
                                .foregroundStyle(row.implemented ? SlotsInk.accent(scheme) : .orange)
                            Spacer()
                        }
                        HStack(spacing: 14) {
                            capFlag("内核锁死", row.kernelLockdown)
                            capFlag("进程归属", row.procAttr)
                            capFlag("执行管控", row.binaryCtrl)
                            capFlag("多槽位组隔离", row.multiSlotGid)
                            Text(row.rootReq ? "需管理员权限" : "免 root")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Text(row.note)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(12)
                    .background(Color.secondary.opacity(0.06), in: RoundedRectangle(cornerRadius: 8))
                }
            }
        }
    }

    private func capFlag(_ title: String, _ supported: Bool) -> some View {
        Label(title, systemImage: supported ? "checkmark.circle.fill" : "minus.circle")
            .font(.caption)
            .foregroundStyle(supported ? SlotsInk.accent(scheme) : .secondary)
    }
}

// MARK: - Sheets

private struct IdentifiableString: Identifiable {
    let id = UUID()
    let value: String
}

private struct IdentifiableBundle: Identifiable {
    let id = UUID()
    let bundle: BrowserIntegrationBundleDTO
}

private struct IdentifiableDossier: Identifiable {
    let id = UUID()
    let dossier: GeoCorrectionDossierDTO
}

private struct SlotEditorState: Identifiable {
    let id = UUID()
    let existing: SlotSummaryDTO?
}

private struct SlotEditorSheet: View {
    @ObservedObject var store: SlotsAndHygieneStore
    let initial: SlotEditorState
    @Environment(\.dismiss) private var dismiss

    @State private var slotId = ""
    @State private var name = ""
    @State private var tier: SlotTierKind = .standard
    @State private var listenPortText = "0"
    @State private var nodeOrChainId = ""
    @State private var policyPackId = "privacy_audit"
    @State private var antiLocationLevel: AntiLocationLevelKind = .standard
    @State private var requireProxyAuth = true
    @State private var browserHint = ""
    @State private var egressIp = ""
    @State private var errorText: String? = nil

    private var isEdit: Bool { initial.existing != nil }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(isEdit ? "编辑隔离槽位" : "新建隔离槽位")
                .font(.system(size: 16, weight: .semibold))

            if !isEdit {
                HStack(spacing: 8) {
                    Text("快速模板：")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Button("Claude 高净值") {
                        slotId = "claude-main"
                        name = "Claude 高净值隔离"
                        tier = .highRiskClean
                        policyPackId = "claude_ai_strict"
                        antiLocationLevel = .paranoid
                        requireProxyAuth = true
                        browserHint = "camoufox"
                        errorText = nil
                    }
                    .controlSize(.small)
                    Button("跨境电商店铺") {
                        slotId = "shop-us-1"
                        name = "US 跨境店铺 #1"
                        tier = .highRiskClean
                        policyPackId = "cross_border_ecommerce"
                        antiLocationLevel = .paranoid
                        requireProxyAuth = true
                        browserHint = "adspower"
                        errorText = nil
                    }
                    .controlSize(.small)
                    Button("零风险自测 (Canary)") {
                        slotId = "canary-test"
                        name = "Canary 零风险自测"
                        tier = .standard
                        policyPackId = "privacy_audit"
                        antiLocationLevel = .standard
                        requireProxyAuth = false
                        browserHint = "chrome"
                        errorText = nil
                    }
                    .controlSize(.small)
                    Spacer()
                }
            }

            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 10) {
                GridRow {
                    Text("槽位 ID").foregroundStyle(.secondary)
                    TextField("小写字母/数字/-/_ (如 us-shop-1)", text: $slotId)
                        .textFieldStyle(.roundedBorder)
                        .disabled(isEdit)
                }
                GridRow {
                    Text("显示名称").foregroundStyle(.secondary)
                    TextField("例如 US Amazon Store #1", text: $name)
                        .textFieldStyle(.roundedBorder)
                }
                GridRow {
                    Text("风险等级").foregroundStyle(.secondary)
                    Picker("等级", selection: $tier) {
                        ForEach(SlotTierKind.allCases) { t in
                            Text(t.displayName).tag(t)
                        }
                    }.labelsHidden()
                }
                GridRow {
                    Text("本地端口").foregroundStyle(.secondary)
                    TextField("0 = 自动分配，或 1024-65535", text: $listenPortText)
                        .textFieldStyle(.roundedBorder)
                }
                GridRow {
                    Text("绑定节点/链").foregroundStyle(.secondary)
                    HStack {
                        TextField("留空使用默认节点", text: $nodeOrChainId)
                            .textFieldStyle(.roundedBorder)
                        if !store.availableNodes.isEmpty {
                            Menu("选择") {
                                Button("默认节点") { nodeOrChainId = "" }
                                ForEach(store.availableNodes) { n in
                                    Button("\(n.name) (\(n.`protocol`))") { nodeOrChainId = n.name }
                                }
                            }
                            .frame(width: 68)
                        }
                    }
                }
                GridRow {
                    Text("策略包").foregroundStyle(.secondary)
                    Picker("策略包", selection: $policyPackId) {
                        let ids = store.availablePacks.isEmpty
                            ? ["privacy_audit", "claude_ai_strict", "cross_border_ecommerce", "ai_multi_provider", "custom"]
                            : store.availablePacks.map(\.id)
                        ForEach(ids, id: \.self) { id in
                            Text(id).tag(id)
                        }
                    }.labelsHidden()
                }
                GridRow {
                    Text("防定位等级").foregroundStyle(.secondary)
                    Picker("防定位", selection: $antiLocationLevel) {
                        ForEach(AntiLocationLevelKind.allCases) { lvl in
                            Text(lvl.displayName).tag(lvl)
                        }
                    }.labelsHidden()
                }
                GridRow {
                    Text("浏览器提示").foregroundStyle(.secondary)
                    TextField("可选: adspower / hubstudio / bitbrowser / camoufox", text: $browserHint)
                        .textFieldStyle(.roundedBorder)
                }
                GridRow {
                    Text("校验出口 IP").foregroundStyle(.secondary)
                    TextField("可选，用于高净值槽位健康准入校验", text: $egressIp)
                        .textFieldStyle(.roundedBorder)
                }
            }
            .font(.callout)

            Toggle("要求本地代理鉴权（HTTP Basic / SOCKS5 RFC 1929，常量时间校验）", isOn: $requireProxyAuth)
                .font(.callout)

            if let err = errorText, !err.isEmpty {
                Text(err).font(.caption).foregroundStyle(.orange)
            }

            HStack {
                Spacer()
                Button("取消", role: .cancel) { dismiss() }
                Button(isEdit ? "保存" : "创建") { submit() }
                    .buttonStyle(.borderedProminent)
                    .disabled(store.busy)
            }
        }
        .padding(22)
        .frame(width: 520)
        .onAppear {
            if let existing = initial.existing {
                slotId = existing.slotId
                name = existing.name
                tier = existing.tier
                listenPortText = String(existing.configuredPort)
                nodeOrChainId = existing.nodeOrChainId ?? ""
                policyPackId = existing.policyPackId
                antiLocationLevel = existing.antiLocationLevel
                requireProxyAuth = existing.requireProxyAuth
                browserHint = existing.allowBrowserProfileHint ?? ""
            }
        }
    }

    private func submit() {
        let trimmedId = slotId.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedId.isEmpty, !trimmedName.isEmpty else {
            errorText = "槽位 ID 和显示名称不能为空。"
            return
        }
        guard let port = UInt16(listenPortText.trimmingCharacters(in: .whitespaces)),
              port == 0 || port >= 1024
        else {
            errorText = "端口必须为 0（自动分配）或 1024..=65535。"
            return
        }
        let config = SlotConfigDTO(
            slotId: trimmedId,
            name: trimmedName,
            tier: tier,
            listenPort: port,
            nodeOrChainId: nodeOrChainId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : nodeOrChainId.trimmingCharacters(in: .whitespacesAndNewlines),
            policyPackId: policyPackId,
            egressPin: initial.existing?.egressPin,
            antiLocationLevel: antiLocationLevel,
            requireProxyAuth: requireProxyAuth,
            allowBrowserProfileHint: browserHint.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : browserHint.trimmingCharacters(in: .whitespacesAndNewlines),
            protectedGid: initial.existing?.protectedGid
        )
        Task {
            let ok = await store.createOrUpdateSlot(isEdit: isEdit, config: config, egressIp: egressIp.isEmpty ? nil : egressIp)
            if ok { dismiss() }
        }
    }
}

private struct BrowserIntegrationSheet: View {
    let bundle: BrowserIntegrationBundleDTO
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var scheme
    @State private var copiedHint: String? = nil

    private var safeSlotDirComponent: String {
        let allowed = bundle.slotId.filter { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }
        return allowed.isEmpty ? "default" : allowed
    }

    private var isolatedChromeCommand: String {
        let flags = bundle.chromiumLaunchArgs.joined(separator: " ")
        return "open -na \"Google Chrome\" --args --user-data-dir=\"/tmp/airlock-slot-\(safeSlotDirComponent)\" --proxy-server=\"\(bundle.httpProxyUri)\"" + (flags.isEmpty ? "" : " \(flags)")
    }

    private var shellProxyExportCommand: String {
        let socks5h = bundle.socks5ProxyUri.replacingOccurrences(of: "socks5://", with: "socks5h://")
        return "export HTTPS_PROXY=\"\(bundle.httpProxyUri)\" HTTP_PROXY=\"\(bundle.httpProxyUri)\" ALL_PROXY=\"\(socks5h)\""
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    Text("指纹浏览器接入配置 · \(bundle.slotName)")
                        .font(.system(size: 16, weight: .semibold))
                    Spacer()
                    if bundle.passwordConfigured {
                        Label("已配置鉴权密码（已脱敏）", systemImage: "lock.fill")
                            .font(.caption)
                            .foregroundStyle(SlotsInk.accent(scheme))
                    }
                }

                Group {
                    copyRow("HTTP 代理（无凭据）", bundle.httpProxyUri)
                    copyRow("SOCKS5 代理（无凭据）", bundle.socks5ProxyUri.replacingOccurrences(of: "socks5://", with: "socks5h://"))
                    if let user = bundle.authUsername {
                        copyRow("鉴权用户名", user)
                    }
                    if let fp = bundle.passwordFingerprintSha256 {
                        copyRow("密码指纹 SHA-256", fp)
                    }
                }

                Divider()

                VStack(alignment: .leading, spacing: 8) {
                    Text("一键启动命令（不碰主力浏览器 / 零明文凭据）")
                        .font(.system(size: 13, weight: .semibold))
                    HStack(spacing: 8) {
                        Button("复制隔离 Chrome 命令") {
                            copyToClipboard(isolatedChromeCommand, label: "隔离 Chrome 启动命令")
                        }
                        .controlSize(.small)
                        .buttonStyle(.borderedProminent)
                        Button("复制终端代理命令") {
                            copyToClipboard(shellProxyExportCommand, label: "终端代理导出命令")
                        }
                        .controlSize(.small)
                        Spacer()
                    }
                    Text(isolatedChromeCommand)
                        .font(.system(size: 10.5, design: .monospaced))
                        .textSelection(.enabled)
                        .padding(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 6))
                    if bundle.requireProxyAuth {
                        Text("提示：当前槽位启用了鉴权，首次请求时浏览器会弹窗要求输入用户名与密码；若仅作本地 Canary 自测可在槽位设置中关闭本地鉴权。")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                Divider()

                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text("Chromium 防定位 / WebRTC 策略 JSON")
                            .font(.system(size: 13, weight: .semibold))
                        Spacer()
                        Button("复制策略 JSON") {
                            copyToClipboard(bundle.chromiumPolicyJson.prettyJSONString(), label: "策略 JSON")
                        }.controlSize(.small)
                    }
                    Text(bundle.chromiumPolicyJson.prettyJSONString())
                        .font(.system(size: 11, design: .monospaced))
                        .textSelection(.enabled)
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 6))
                }

                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text("Chromium 启动参数（Launch Flags）")
                            .font(.system(size: 13, weight: .semibold))
                        Spacer()
                        Button("复制启动参数") {
                            copyToClipboard(bundle.chromiumLaunchArgs.joined(separator: " "), label: "启动参数")
                        }.controlSize(.small)
                    }
                    Text(bundle.chromiumLaunchArgs.joined(separator: "\n"))
                        .font(.system(size: 11, design: .monospaced))
                        .textSelection(.enabled)
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 6))
                }

                if !bundle.browserHints.isEmpty {
                    Divider()
                    Text("常见指纹浏览器接入提示")
                        .font(.system(size: 13, weight: .semibold))
                    ForEach(bundle.browserHints) { hint in
                        VStack(alignment: .leading, spacing: 3) {
                            Text("\(hint.displayName) · \(hint.proxyProtocol)")
                                .font(.system(size: 12, weight: .semibold))
                            ForEach(hint.setupSteps, id: \.self) { step in
                                Text("• \(step)").font(.caption).foregroundStyle(.secondary)
                            }
                            if !hint.recommendedSettings.isEmpty {
                                Text("建议: " + hint.recommendedSettings.joined(separator: " / "))
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }

                Text(bundle.isolationBoundaryNote)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.top, 4)

                HStack {
                    if let hint = copiedHint {
                        Text("已复制：\(hint)").font(.caption).foregroundStyle(SlotsInk.accent(scheme))
                    }
                    Spacer()
                    Button("关闭") { dismiss() }.buttonStyle(.borderedProminent)
                }
            }
            .padding(22)
        }
        .frame(width: 620, height: 560)
    }

    private func copyRow(_ label: String, _ value: String) -> some View {
        HStack(spacing: 8) {
            Text(label).font(.caption).foregroundStyle(.secondary).frame(width: 145, alignment: .leading)
            Text(value).font(.system(size: 12, design: .monospaced)).textSelection(.enabled).lineLimit(1)
            Spacer()
            Button("复制") { copyToClipboard(value, label: label) }.controlSize(.mini)
        }
    }

    private func copyToClipboard(_ text: String, label: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        copiedHint = label
    }
}

private struct QuarantineSheet: View {
    @ObservedObject var store: SlotsAndHygieneStore
    let initialIP: String
    @Environment(\.dismiss) private var dismiss

    @State private var ip = ""
    @State private var reason = "Google 区域漂移 / 送中风险"
    @State private var cooldownDaysText = "14"

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("隔离冷却 IP")
                .font(.system(size: 16, weight: .semibold))
            TextField("公网出口 IP（例如 203.0.113.10）", text: $ip).textFieldStyle(.roundedBorder)
            TextField("隔离原因", text: $reason).textFieldStyle(.roundedBorder)
            HStack {
                Text("冷却天数").foregroundStyle(.secondary)
                TextField("14", text: $cooldownDaysText).textFieldStyle(.roundedBorder).frame(width: 80)
                Spacer()
            }
            HStack {
                Spacer()
                Button("取消", role: .cancel) { dismiss() }
                Button("确认隔离", role: .destructive) {
                    let days = UInt32(cooldownDaysText.trimmingCharacters(in: .whitespaces))
                    Task {
                        let ok = await store.quarantineIP(
                            ip: ip.trimmingCharacters(in: .whitespacesAndNewlines),
                            reason: reason.trimmingCharacters(in: .whitespacesAndNewlines),
                            cooldownDays: days
                        )
                        if ok { dismiss() }
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(ip.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || store.busy)
            }
        }
        .padding(22)
        .frame(width: 440)
        .onAppear { ip = initialIP }
    }
}

private struct GeoCorrectionDossierSheet: View {
    let dossier: GeoCorrectionDossierDTO
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var scheme
    @State private var copied = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Text("官方地理纠偏报告 · \(dossier.ip)")
                    .font(.system(size: 16, weight: .semibold))
                Text(dossier.honestDisclaimer)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(10)
                    .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 6))

                if !dossier.officialLinks.isEmpty {
                    Text("官方提交入口（手动打开提交）")
                        .font(.system(size: 13, weight: .semibold))
                    ForEach(dossier.officialLinks) { link in
                        HStack(alignment: .firstTextBaseline) {
                            if let url = URL(string: link.url),
                               url.scheme?.lowercased() == "https",
                               let host = url.host,
                               !host.isEmpty {
                                Link(link.provider + " ↗", destination: url)
                                    .font(.callout)
                            } else {
                                Text(link.provider).font(.callout)
                            }
                            Text("· \(link.purpose)").font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }

                Divider()

                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text("可复制纠偏文本")
                            .font(.system(size: 13, weight: .semibold))
                        Spacer()
                        Button(copied ? "已复制" : "复制报告") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(dossier.copyReadyReport, forType: .string)
                            copied = true
                        }.controlSize(.small)
                    }
                    Text(dossier.copyReadyReport)
                        .font(.system(size: 11, design: .monospaced))
                        .textSelection(.enabled)
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 6))
                }

                if !dossier.rfc8805GeofeedExample.isEmpty {
                    Text("RFC 8805 Geofeed 参考（供 ISP 管理员）")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text(dossier.rfc8805GeofeedExample)
                        .font(.system(size: 11, design: .monospaced))
                        .textSelection(.enabled)
                        .padding(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.secondary.opacity(0.06), in: RoundedRectangle(cornerRadius: 6))
                }

                HStack {
                    if copied {
                        Text("已复制到剪贴板").font(.caption).foregroundStyle(SlotsInk.accent(scheme))
                    }
                    Spacer()
                    Button("关闭") { dismiss() }.buttonStyle(.borderedProminent)
                }
            }
            .padding(22)
        }
        .frame(width: 620, height: 540)
    }
}

private struct RecordSubmissionSheet: View {
    @ObservedObject var store: SlotsAndHygieneStore
    let initialIP: String
    @Environment(\.dismiss) private var dismiss

    @State private var ip = ""
    @State private var provider = "Google IP Problem Report"
    @State private var referenceNote = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("登记官方纠偏提交记录")
                .font(.system(size: 16, weight: .semibold))
            TextField("IP 地址", text: $ip).textFieldStyle(.roundedBorder)
            Picker("目标平台", selection: $provider) {
                Text("Google IP Problem Report").tag("Google IP Problem Report")
                Text("MaxMind").tag("MaxMind")
                Text("IPinfo").tag("IPinfo")
                Text("IP2Location").tag("IP2Location")
                Text("ISP RFC 8805 Geofeed").tag("ISP RFC 8805 Geofeed")
            }
            TextField("工单号或备注（勿填密码）", text: $referenceNote).textFieldStyle(.roundedBorder)
            HStack {
                Spacer()
                Button("取消", role: .cancel) { dismiss() }
                Button("保存记录") {
                    Task {
                        let ok = await store.recordSubmission(
                            ip: ip.trimmingCharacters(in: .whitespacesAndNewlines),
                            provider: provider,
                            referenceNote: referenceNote.trimmingCharacters(in: .whitespacesAndNewlines)
                        )
                        if ok { dismiss() }
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(ip.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || store.busy)
            }
        }
        .padding(22)
        .frame(width: 440)
        .onAppear { ip = initialIP }
    }
}

// MARK: - Formatting Helpers

private func splitCSV(_ text: String) -> [String] {
    text.split(whereSeparator: { $0 == "," || $0 == "\n" || $0 == ";" })
        .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
        .filter { !$0.isEmpty }
}

private func formatCooldownRemaining(untilMs: UInt64?) -> String? {
    guard let untilMs, untilMs > 0 else { return nil }
    let nowMs = UInt64(Date().timeIntervalSince1970 * 1000.0)
    guard untilMs > nowMs else { return "已到期" }
    let remainSec = (untilMs - nowMs) / 1000
    let days = remainSec / 86_400
    let hours = (remainSec % 86_400) / 3_600
    if days > 0 { return "\(days) 天 \(hours) 小时" }
    let mins = (remainSec % 3_600) / 60
    if hours > 0 { return "\(hours) 小时 \(mins) 分钟" }
    return "\(max(1, mins)) 分钟"
}

private func formatBytes(_ bytes: UInt64) -> String {
    if bytes < 1024 { return "\(bytes) B" }
    if bytes < 1_048_576 { return String(format: "%.1f KB", Double(bytes) / 1024.0) }
    if bytes < 1_073_741_824 { return String(format: "%.1f MB", Double(bytes) / 1_048_576.0) }
    return String(format: "%.2f GB", Double(bytes) / 1_073_741_824.0)
}
