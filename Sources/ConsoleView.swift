import SwiftUI
import AppKit

enum ConsolePage: String, CaseIterable, Identifiable {
    case protection = "概览"
    case proxy = "代理"
    case traffic = "流量监控"
    case slotsHygiene = "槽位与养护"
    case enforcement = "启动保护"
    case updates = "软件更新"
    case claude = "Claude 检测"
    case coffee = "网络连通"
    case setup = "设置向导"
    var id: String { rawValue }
    var symbol: String {
        switch self {
        case .protection: return "square.grid.2x2.fill"
        case .proxy: return "arrow.triangle.swap"
        case .traffic: return "shield.lefthalf.filled"
        case .slotsHygiene: return "square.stack.3d.up.fill"
        case .enforcement: return "lock.shield"
        case .updates: return "arrow.triangle.2.circlepath"
        case .claude: return "waveform.path.ecg"
        case .coffee: return "network"
        case .setup: return "checklist"
        }
    }
    var isCheck: Bool { self == .claude || self == .coffee }
}

private enum Ink {
    static let teal = Color(red: 0.02, green: 0.51, blue: 0.45)
    static let mint = Color(red: 0.36, green: 0.95, blue: 0.77)
    static let sky = Color(red: 0.52, green: 0.76, blue: 1)
    static func accent(_ scheme: ColorScheme) -> Color { scheme == .dark ? mint : Color(red: 0, green: 0.41, blue: 0.36) }
    static func canvas(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? Color(red: 0.08, green: 0.10, blue: 0.12) : Color.white
    }
}

private enum ConsoleLayout {
    static let contentWidth: CGFloat = 1040
    static let gutter: CGFloat = 34
    static let sectionGap: CGFloat = 36
}

private extension View {
    func pageMargins() -> some View {
        frame(maxWidth: ConsoleLayout.contentWidth, alignment: .leading)
            .padding(.horizontal, ConsoleLayout.gutter).padding(.top, 18).padding(.bottom, 32)
            .frame(maxWidth: .infinity)
    }
}

private struct Indicator: View {
    let label: String
    let ok: Bool
    @Environment(\.colorScheme) private var scheme
    var body: some View {
        Label(label, systemImage: ok ? "checkmark.circle.fill" : "exclamationmark.circle.fill")
            .font(.system(size: 12, weight: .medium))
            .foregroundStyle(ok ? Ink.accent(scheme) : Color.orange)
    }
}

private struct SectionTitle: View {
    let title: String
    init(_ title: String) { self.title = title }
    var body: some View {
        Text(title).font(.system(size: 16, weight: .semibold)).accessibilityAddTraits(.isHeader)
    }
}

private struct NavItem: View {
    let item: ConsolePage
    @ObservedObject var model: GuardModel
    @Environment(\.colorScheme) private var scheme
    @State private var hovering = false
    private var chosen: Bool { model.selectedPage == item }

    var body: some View {
        Button { model.selectedPage = item } label: {
            HStack(spacing: 11) {
                Image(systemName: item.symbol).font(.system(size: 15, weight: .medium)).frame(width: 20)
                Text(item.rawValue).font(.system(size: 14, weight: chosen ? .semibold : .regular))
                Spacer(minLength: 2)
                if item == .updates && model.updateCount > 0 {
                    Text("\(model.updateCount)").font(.caption.bold()).frame(width: 19, height: 19)
                        .foregroundStyle(.white).background(Ink.teal, in: Circle())
                        .accessibilityLabel("\(model.updateCount) 个更新")
                }
            }.foregroundStyle(chosen ? Ink.accent(scheme) : .primary)
                .padding(.horizontal, 11).frame(height: 38)
                .background(chosen ? Ink.teal.opacity(scheme == .dark ? 0.23 : 0.13)
                            : Color.primary.opacity(hovering ? 0.06 : 0), in: RoundedRectangle(cornerRadius: 10))
                .contentShape(Rectangle())
        }.buttonStyle(.plain).onHover { hovering = $0 }
            .accessibilityAddTraits(chosen ? .isSelected : [])
    }
}

struct ConsoleView: View {
    @ObservedObject var model: GuardModel
    @StateObject private var pages = LocalPages()
    @State private var openedChecks = false
    @State private var proxy = false
    @Environment(\.colorScheme) private var scheme
    private var page: ConsolePage { model.selectedPage }
    private var version: String { Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "" }
    private var sidebar: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 9) {
                Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 37, height: 37)
                VStack(alignment: .leading, spacing: 3) {
                    Text("Claude Monitor").font(.system(size: 15, weight: .semibold))
                    Text(version).font(.caption).foregroundStyle(.secondary).monospacedDigit()
                }
            }.padding(.leading, 6).padding(.bottom, 19)
            group("控制台")
            NavItem(item: .protection, model: model)
            NavItem(item: .proxy, model: model)
            NavItem(item: .traffic, model: model)
            NavItem(item: .slotsHygiene, model: model)
            NavItem(item: .enforcement, model: model)
            NavItem(item: .updates, model: model)
            group("网络诊断").padding(.top, 18)
            NavItem(item: .claude, model: model)
            NavItem(item: .coffee, model: model)
            Spacer()
            NavItem(item: .setup, model: model)
            Button { showLogs() } label: {
                Label("查看日志", systemImage: "doc.text.magnifyingglass")
                    .font(.system(size: 13)).frame(maxWidth: .infinity, alignment: .leading)
                    .padding(10).contentShape(Rectangle())
            }.buttonStyle(.plain)
            HStack(spacing: 8) {
                Circle().fill(model.ready ? Ink.teal : .orange).frame(width: 7, height: 7)
                Text(model.ready ? "网关在线" : (model.manual ? "手动断网" : "网关未放行")).font(.callout)
                Spacer()
                if model.port > 0 { Text("\(String(model.port))").font(.system(.caption, design: .monospaced)) }
            }.foregroundStyle(.secondary).padding(.horizontal, 10).padding(.vertical, 9)
        }.padding(.horizontal, 13).padding(.top, 20).padding(.bottom, 13)
            .frame(width: 198).frame(maxHeight: .infinity)
            .background(.regularMaterial)
    }

    private func group(_ title: String) -> some View {
        Text(title).font(.system(size: 11, weight: .semibold)).foregroundStyle(.secondary)
            .padding(.leading, 12).padding(.bottom, 2)
    }

    private var top: some View {
        HStack(spacing: 10) {
            Text(page.rawValue).font(.system(size: 23, weight: .bold)).accessibilityAddTraits(.isHeader)
            Spacer()
            if page != .proxy {
                Button { proxy.toggle() } label: {
                    Label("代理", systemImage: "arrow.triangle.swap").labelStyle(.titleAndIcon)
                }.help("查看代理路径与断网控制")
                    .popover(isPresented: $proxy, arrowEdge: .bottom) { ProxyDetails(model: model, isPresented: $proxy) }
            }
            if page != .setup || (model.firewall && !model.manual) { GatewayButton(model: model) }
        }.controlSize(.large).frame(maxWidth: ConsoleLayout.contentWidth)
            .padding(.horizontal, ConsoleLayout.gutter).padding(.top, 19).padding(.bottom, 12)
    }

    var body: some View {
        HStack(spacing: 0) {
            sidebar
            Divider()
            VStack(spacing: 0) {
                top
                ZStack {
                    if page == .protection { Dashboard(model: model) }
                    if page == .proxy { ProxyPage(store: model.proxyStore) }
                    if page == .traffic { TrafficPage(store: model.trafficStore) }
                    if page == .slotsHygiene { SlotsAndHygieneView(store: model.slotsStore) }
                    if page == .enforcement { Enforcement(model: model) }
                    if page == .updates { UpdatesPane(model: model) }
                    if page == .setup { SetupPage(model: model) }
                    if openedChecks {
                        ChecksPane(model: model.checks, pages: pages)
                            .opacity(page.isCheck ? 1 : 0).allowsHitTesting(page.isCheck).accessibilityHidden(!page.isCheck)
                    }
                }.frame(maxWidth: .infinity, maxHeight: .infinity)
            }.background(Ink.canvas(scheme).ignoresSafeArea())
        }.frame(minWidth: 898, minHeight: 640).tint(Ink.teal)
            .onAppear { select(page) }.onChange(of: page) { select($0) }
    }

    private func select(_ page: ConsolePage) {
        if page == .proxy { proxy = false }
        guard page.isCheck else { return }
        openedChecks = true
        model.checks.startIfNeeded()
        pages.select(page == .coffee ? "coffee" : "claude")
        pages.attach(model.checks)
    }
    private func showLogs() {
        NSWorkspace.shared.open(FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/ClashForClaude"))
    }
}

private struct GatewayButton: View {
    @ObservedObject var model: GuardModel
    var body: some View {
        if !model.firewall {
            Button(model.authorizing ? "等待授权…" : "启用系统保护") { model.send("authorize") }
                .buttonStyle(.borderedProminent).disabled(model.authorizing || model.fatal)
        } else if model.manual {
            Button("恢复并检测") { model.send("resume") }.buttonStyle(.borderedProminent)
        } else {
            Button("立即断网", role: .destructive) { model.send("block") }
                .help("仅阻断受保护应用的网关连接")
        }
    }
}

private struct ProxyDetails: View {
    @ObservedObject var model: GuardModel
    @Binding var isPresented: Bool
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack { Text("代理路径").font(.headline); Spacer(); Indicator(label: model.ready ? "已连接" : "已阻断", ok: model.ready) }
            row("应用网关", model.port > 0 ? "127.0.0.1:\(model.port)" : "等待启动")
            row(model.managed ? "Airlock 安全内核" : "Clash 入口", model.managed ? "进程内直连" : "127.0.0.1:\(model.upstream)")
            if let mode = model.routeInfo["mode"], let active = model.routeInfo["active"] {
                row(mode, active)
                if let members = model.routeInfo["members"] {
                    Text("最近测速  " + members).font(.callout).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            if !model.routeNote.isEmpty && !model.manual {
                Text(model.routeNote).foregroundStyle(.orange).font(.callout)
                    .fixedSize(horizontal: false, vertical: true)
            }
            row("网络接口", model.tunDevice.isEmpty ? "等待检测" : model.tunDevice)
            row("进程核验", "\(model.auditedProcesses) 个")
            Text(model.tunReason).foregroundStyle(.secondary).font(.callout).fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 8) {
                Button("重新检测") { model.send("resume") }.disabled(model.manual || !model.firewall)
                Button("管理代理…") {
                    isPresented = false
                    model.selectedPage = .proxy
                }
                Spacer(minLength: 4)
                GatewayButton(model: model)
            }
        }.padding(20).frame(width: 334)
    }
    private func row(_ title: String, _ value: String) -> some View {
        HStack { Text(title).foregroundStyle(.secondary); Spacer(); Text(value).monospacedDigit().textSelection(.enabled) }
    }
}

private struct TrafficPlot: View {
    @Environment(\.colorScheme) private var scheme
    private var download: Color { scheme == .dark ? Ink.mint : Ink.teal }
    private var upload: Color { scheme == .dark ? Ink.sky : Color(red: 0.12, green: 0.39, blue: 0.87) }
    let samples: [RateSample]
    let enabled: Bool

    private func rate(_ value: Double?) -> String {
        guard enabled, let value else { return "—" }
        if value < 1024 { return "\(Int(value)) B/s" }
        if value < 1_048_576 { return String(format: "%.1f KB/s", value / 1024) }
        return String(format: "%.1f MB/s", value / 1_048_576)
    }

    var body: some View {
        VStack(spacing: 6) {
            Canvas { context, size in
                for i in 0...2 {
                    let y = (size.height - 1) * CGFloat(i) / 2
                    var rule = Path()
                    rule.move(to: CGPoint(x: 0, y: y))
                    rule.addLine(to: CGPoint(x: size.width, y: y))
                    context.stroke(rule, with: .color(.secondary.opacity(0.19)),
                                   style: StrokeStyle(lineWidth: 0.7, dash: [3, 4]))
                }
                guard let last = samples.last, samples.count > 1 else { return }
                let peak = samples.reduce(1.0) { max($0, $1.incoming, $1.outgoing) }
                for incoming in [true, false] {
                    let tint = incoming ? download : upload
                    let points = samples.map { sample -> CGPoint in
                        let x = (1 - (last.stamp - sample.stamp) / 60) * (size.width - 3)
                        let y = (1 - (incoming ? sample.incoming : sample.outgoing) / peak) * (size.height - 6)
                        return CGPoint(x: x, y: y + 3)
                    }
                    var path = Path()
                    path.addLines(points)
                    var area = path
                    area.addLine(to: CGPoint(x: points.last!.x, y: size.height))
                    area.addLine(to: CGPoint(x: points[0].x, y: size.height))
                    area.closeSubpath()
                    context.fill(area, with: .linearGradient(Gradient(colors: [tint.opacity(0.20), tint.opacity(0.01)]),
                                                            startPoint: .zero, endPoint: CGPoint(x: 0, y: size.height)))
                    context.stroke(path, with: .color(tint), style: StrokeStyle(lineWidth: 1.6, lineJoin: .round))
                    let end = points.last!
                    context.fill(Path(ellipseIn: CGRect(x: end.x - 2.2, y: end.y - 2.2, width: 4.4, height: 4.4)),
                                 with: .color(tint))
                }
            }.frame(height: 50).accessibilityHidden(true)
            HStack(spacing: 12) {
                Label(rate(samples.last?.incoming), systemImage: "arrow.down").foregroundStyle(download)
                Label(rate(samples.last?.outgoing), systemImage: "arrow.up").foregroundStyle(upload)
            }.font(.system(size: 12, weight: .medium, design: .rounded)).monospacedDigit()
                .lineLimit(1).minimumScaleFactor(0.85)
        }.help("近 60 秒网关速率，向下为下载，向上为上传")
    }
}

private struct GatewaySummary: View {
    @ObservedObject var model: GuardModel
    private var title: String {
        if model.fatal { return "网关未就绪" }
        if model.manual { return "已手动断网" }
        if model.authorizing && !model.firewall { return "正在启动系统保护" }
        if !model.firewall { return "等待启用保护" }
        if model.ready { return model.vpnRetrying ? "出口查询重试中" : "代理已连接" }
        return "受保护应用已断网"
    }
    @Environment(\.colorScheme) private var scheme
    private var tint: Color {
        model.ready && !model.vpnRetrying ? (scheme == .dark ? Ink.mint : Ink.teal) : .orange
    }

    var body: some View {
        VStack(spacing: 27) {
            HStack(spacing: 16) {
                Image(systemName: model.ready ? "checkmark.shield.fill" : "shield.slash.fill")
                    .font(.system(size: 44, weight: .medium)).foregroundStyle(tint)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 7) {
                    Text(title).font(.system(size: 25, weight: .semibold))
                    Text(model.manual ? "手动恢复并通过检查后，受保护应用才能联网。" : model.reason)
                        .foregroundStyle(.secondary).font(.system(size: 13))
                        .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                    if !model.routeNote.isEmpty && !model.manual && model.firewall && model.tun {
                        Text(model.routeNote).font(.callout).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }.frame(maxWidth: .infinity, alignment: .leading)
                TrafficPlot(samples: model.traffic.samples, enabled: model.ready)
                    .frame(minWidth: 210, idealWidth: 275, maxWidth: 310)
            }
            HStack(spacing: 0) {
                metric("网关端口", model.port > 0 ? String(model.port) : "—", "point.3.connected.trianglepath.dotted")
                metric("检测耗时", model.ready && model.latency > 0 ? "\(model.latency) ms" : "—", "timer")
                metric("活动连接", String(model.connections), "link")
                metric("累计转发", ByteCountFormatter.string(fromByteCount: Int64(model.upload + model.download),
                                                            countStyle: .binary), "arrow.up.arrow.down")
            }
        }
    }

    private func metric(_ name: String, _ value: String, _ icon: String) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Label(name, systemImage: icon).font(.system(size: 12)).foregroundStyle(.secondary)
            Text(value).font(.system(size: 22, weight: .semibold, design: .rounded))
                .monospacedDigit().lineLimit(1).minimumScaleFactor(0.8).textSelection(.enabled)
        }.frame(maxWidth: .infinity, alignment: .leading)
    }
}

private struct MonitorPane: View {
    @ObservedObject var model: GuardModel
    private var sample: MonitoringState { model.monitoring }
    private var exit: String {
        guard model.ready, model.vpnReady else { return "等待必检通过" }
        if model.vpnRetrying { return "等待新出口样本" }
        return model.vpnChecks.first(where: { $0.id == "exit" && $0.ok })?.detail ?? "等待出口验证"
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 13) {
            HStack {
                SectionTitle("网络监控")
                Spacer()
                if let stamp = sample.checked {
                    Text(stamp.formatted(date: .omitted, time: .standard)).foregroundStyle(.secondary)
                        .monospacedDigit().font(.caption)
                }
                Button(sample.busy ? "采样中…" : (sample.requested ? "已排队" : "复查 DNS")) { model.send("sample-dns") }
                    .controlSize(.small).disabled(!model.ready || sample.busy || sample.requested)
                    .help("每 5 分钟采样。手动复查间隔至少 30 秒，不会重置现有连接。")
            }.frame(minHeight: 22)
            line("公网出口", exit, false)
                .help(sample.exitChange.map { "上次变更 " + $0.formatted() } ?? "最近一次通过验证的公网出口")
            line("DNS 采样", sample.dns + (sample.retry ? " · 30 秒后复查" : ""),
                 ["warning", "unknown", "partial"].contains(sample.state))
                .help("解析器归属仅供排查。可前往 Claude 检测查看完整信息。")
            line("连接抽查", sample.peers, sample.other > 0 || sample.partial)
                .help("每 5 秒抽查专用组进程的连接。")
            Spacer(minLength: 0)
        }
    }
    private func line(_ key: String, _ value: String, _ warning: Bool) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(key).foregroundStyle(.secondary).frame(width: 58, alignment: .leading)
            Text(value).foregroundColor(warning ? .orange : .primary).monospacedDigit()
                .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
        }.font(.system(size: 13))
    }
}

private struct SafetyPane: View {
    @ObservedObject var model: GuardModel
    @State private var expanded = false
    private var vpnLabel: String {
        if !model.vpnReady { return "待核验" }
        if model.vpnRetrying { return "正在重试" }
        let checks = model.vpnChecks
        return checks.isEmpty ? "已通过" : "\(checks.filter { $0.ok }.count) / \(checks.count) 通过"
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 13) {
            HStack {
                SectionTitle("安全检查")
                Spacer()
                Button("启动保护") { model.selectedPage = .enforcement }.controlSize(.small)
            }.frame(minHeight: 22)
            HStack {
                Label("Santa", systemImage: "lock.shield")
                Spacer()
                Indicator(label: model.santaOK ? "已核验" : (model.santaEnabled ? "待核验" : "未接入"), ok: model.santaOK)
            }.help(model.santaDetail)
            HStack {
                Label(model.managed ? "单端口隔离" : "TUN 与防火墙", systemImage: "network")
                Spacer()
                Indicator(label: model.tun && model.firewall ? "正常" : "待核验", ok: model.tun && model.firewall)
            }.help(model.tunReason)
            DisclosureGroup(isExpanded: $expanded) {
                VStack(alignment: .leading, spacing: 10) {
                    Text(model.vpnReason).foregroundStyle(.secondary)
                    ForEach(model.vpnChecks) { check in
                        VStack(alignment: .leading, spacing: 4) {
                            Indicator(label: check.title, ok: check.ok)
                            Text(check.detail).foregroundStyle(.secondary).textSelection(.enabled)
                        }
                    }
                }.font(.callout).frame(maxWidth: .infinity, alignment: .leading).padding(.top, 8)
            } label: {
                HStack {
                    Text("VPN 与出口")
                    Spacer()
                    Indicator(label: vpnLabel, ok: model.vpnReady && !model.vpnRetrying)
                }
            }
            Spacer(minLength: 0)
        }.font(.system(size: 13))
    }
}

private let gatewayIcon: NSImage = {
    let sibling = Bundle.main.bundleURL.deletingLastPathComponent().appendingPathComponent("Claude Gateway.app")
    let local = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Applications/Claude Gateway.app")
    let location = FileManager.default.fileExists(atPath: sibling.path) ? sibling : local
    return NSWorkspace.shared.icon(forFile: location.path)
}()

private struct ApplicationRow: View {
    @ObservedObject var model: GuardModel
    let name: String
    let note: String
    let target: String
    let active: Bool
    let icon: NSImage
    @Environment(\.colorScheme) private var scheme
    private var restricted: Bool { (target == "claude" || target == "code") && model.santaEnabled && !model.santaOK }
    private var updateText: String {
        let item = model.desktopUpdate
        if item.phase == "available" { return "有新版本" }
        if item.phase == "prepared" { return "更新已就绪" }
        if item.phase == "downloading", item.total > 0 { return "下载 \(100 * item.done / item.total)%" }
        return item.busy ? "检查中…" : "安全更新"
    }
    var body: some View {
        HStack(spacing: 12) {
            Image(nsImage: icon).resizable().frame(width: 37, height: 37)
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 9) {
                    Text(name).font(.system(size: 14, weight: .semibold))
                    if active {
                        HStack(spacing: 4) {
                            Circle().fill(model.ready ? Ink.teal : .orange).frame(width: 6, height: 6)
                            Text(target == "code" ? "\(model.codeSessions) 个会话" : "运行中")
                        }.font(.caption).foregroundStyle(.secondary)
                    }
                }
                Text(note).font(.system(size: 12)).foregroundStyle(.secondary).lineLimit(2)
            }
            Spacer(minLength: 3)
            if target == "claude" {
                Button {
                    model.selectedPage = .updates
                    if model.canCheck && !model.updateBusy && model.desktopUpdate.phase == "idle" {
                        model.send("check-updates")
                    }
                } label: {
                    Label(updateText, systemImage: "arrow.down.circle")
                        .foregroundStyle(Ink.accent(scheme)).font(.system(size: 12, weight: .semibold))
                }.buttonStyle(.plain).padding(.trailing, 4)
            }
            Button { model.requestLaunch(target) } label: {
                Text(target == "code" ? "在终端启动" : (active ? "切换到应用" : "保护并启动"))
                    .frame(minWidth: 78)
            }.controlSize(.regular)
                .disabled(model.fatal || model.authorizing || (restricted && (!active || target == "code")))
        }.padding(.vertical, 9)
    }
}

private struct Dashboard: View {
    @ObservedObject var model: GuardModel
    private let workspace = NSWorkspace.shared
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: ConsoleLayout.sectionGap) {
                GatewaySummary(model: model)
                if let warning = model.scopeWarning {
                    Label(warning, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                        .font(.callout).fixedSize(horizontal: false, vertical: true)
                }
                VStack(spacing: 0) {
                    HStack {
                        SectionTitle("受保护应用")
                        Spacer()
                        if model.auditedProcesses > 0 {
                            Text("已核验 \(model.auditedProcesses) 个进程").font(.callout).foregroundStyle(.secondary)
                        }
                    }.padding(.bottom, 6)
                    ApplicationRow(model: model, name: "Claude Desktop",
                                   note: model.desktopUpdate.original.isEmpty ? "专用网关" : "版本 " + model.desktopUpdate.original,
                                   target: "claude", active: model.claude, icon: gatewayIcon)
                    ApplicationRow(model: model, name: "Claude Code", note: model.codeSubtitle, target: "code",
                                   active: model.codeSessions > 0, icon: workspace.icon(forFile: "/System/Applications/Utilities/Terminal.app"))
                    ApplicationRow(model: model, name: "Clash Chrome", note: "独立浏览器资料", target: "chrome",
                                   active: model.chrome, icon: workspace.icon(forFile: "/Applications/Google Chrome.app"))
                    if model.chromiumInstalled {
                        ApplicationRow(model: model, name: "Clash Chromium", note: "内置代理", target: "chromium",
                                       active: model.chromium, icon: workspace.icon(forFile: NSHomeDirectory() + "/Applications/Clash Chromium.app"))
                    }
                }
                HStack(alignment: .top, spacing: 48) {
                    MonitorPane(model: model).frame(minWidth: 278, maxWidth: .infinity)
                    SafetyPane(model: model).frame(minWidth: 230, maxWidth: 338)
                }.fixedSize(horizontal: false, vertical: true)
                if !model.message.isEmpty && !(model.ready && model.message.hasPrefix("系统防火墙自检通过")) {
                    Text(model.message).font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }.pageMargins()
        }
    }
}

private struct UpdatesPane: View {
    @ObservedObject var model: GuardModel
    @Environment(\.colorScheme) private var scheme
    @State private var restoring = false
    private func stamp(_ date: Date) -> String {
        date.formatted(Date.FormatStyle().month(.defaultDigits).day().hour().minute().locale(Locale(identifier: "zh_CN")))
    }

    private var automatic: Binding<Bool> {
        Binding(get: { model.interval > 0 }, set: { model.interval = $0 ? 24 : 0 })
    }
    private var next: String {
        if model.interval == 0 { return "仅在手动检查时查询" }
        if !model.canCheck { return "保护就绪后自动检查" }
        if model.updateBusy { return "正在处理更新…" }
        let times = [model.desktopTimes.due, model.monitorTimes.due].compactMap { $0 }
        guard let date = times.min() else { return "等待首次检查" }
        return "下次检查 " + stamp(date)
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: ConsoleLayout.sectionGap) {
                VStack(alignment: .leading, spacing: 16) {
                    HStack(spacing: 13) {
                        Image(systemName: "arrow.triangle.2.circlepath")
                            .font(.system(size: 29, weight: .medium)).foregroundStyle(Ink.accent(scheme))
                            .frame(width: 48, height: 42)
                        VStack(alignment: .leading, spacing: 5) {
                            SectionTitle(model.interval == 0 ? "自动检查已关闭" : "自动检查更新")
                            Text(next).font(.callout).foregroundStyle(.secondary)
                        }
                        Spacer()
                        if model.interval != 0 {
                            Picker("检查频率", selection: $model.interval) {
                                Text("每 6 小时").tag(6)
                                Text("每天").tag(24)
                                Text("每周").tag(168)
                            }.labelsHidden().fixedSize()
                        }
                        Toggle("自动检查更新", isOn: automatic).toggleStyle(.switch).labelsHidden()
                    }
                    HStack(spacing: 14) {
                        Text(model.canCheck ? "检查和下载使用专用网关。Claude Desktop 和 Santa 升级需手动确认。" :
                            "等待网关、防火墙和 Santa 保护通过后再查询。")
                            .foregroundStyle(.secondary).font(.callout)
                        Spacer()
                        if model.updateBusy { ProgressView().controlSize(.small) }
                        if !model.santaEnabled {
                            Button("设置启动保护") { model.selectedPage = .setup }.controlSize(.large)
                        } else {
                            Button("立即检查") { model.send("check-updates") }
                                .controlSize(.large).disabled(!model.canCheck || model.updateBusy)
                        }
                    }.padding(.leading, 61)
                }
                product(desktop: true)
                product(desktop: false)
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        SectionTitle("Santa 启动保护")
                        Spacer()
                        if model.santaMissing {
                            SantaInstallButton(model: model)
                        } else if model.setup.report?.santa == "ready" && model.santaUpdate.phase == "available" && !model.santaUpdate.original.isEmpty {
                            Button("升级 Santa…") { model.send("santa-install") }
                                .disabled(!model.ready || !model.firewall || model.updateBusy || model.authorizing)
                        }
                        Link("官方版本 ↗", destination: URL(string: "https://github.com/northpolesec/santa/releases/latest")!)
                    }
                    if !model.santaUpdate.original.isEmpty {
                        Text("已安装 " + model.santaUpdate.original +
                            (model.santaUpdate.latest.isEmpty ? "" : "    ·    官方版本 " + model.santaUpdate.latest))
                            .monospacedDigit().font(.callout)
                    }
                    Text(model.santaMissing || model.santaUpdate.detail.isEmpty ? model.santaStatus : model.santaUpdate.detail)
                        .font(.callout).foregroundStyle(.secondary)
                }
                .onAppear { model.refreshSetup() }
                .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
                    model.refreshSetup()
                }
                Label("检查失败不会切换代理或关闭应用。桌面版成功启动并通过复核后，保留当前版和一份回滚备份。",
                      systemImage: "lock.shield").font(.callout).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true).padding(.horizontal, 4)
            }.pageMargins()
        }
    }

    private func product(desktop: Bool) -> some View {
        let state = desktop ? model.desktopUpdate : model.monitorUpdate
        let times = desktop ? model.desktopTimes : model.monitorTimes
        let available = state.phase == "available"
        let current = desktop ? state.original : (Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? state.original)
        return VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 13) {
                Image(nsImage: desktop ? gatewayIcon : NSApp.applicationIconImage)
                    .resizable().frame(width: 48, height: 48)
                VStack(alignment: .leading, spacing: 5) {
                    Text(desktop ? "Claude Desktop" : "Claude Monitor").font(.system(size: 16, weight: .semibold))
                    HStack(spacing: 8) {
                        Text(current.isEmpty ? "等待核验版本" : "版本 " + current)
                        if available {
                            Image(systemName: "arrow.right")
                            Text(state.latest).fontWeight(.semibold).foregroundStyle(Ink.accent(scheme))
                        }
                    }.font(.callout).monospacedDigit().foregroundStyle(.secondary)
                }
                Spacer()
                if desktop {
                    if available {
                        Button { model.send("desktop-prepare") } label: {
                            Label("下载并验证", systemImage: "arrow.down.circle")
                                .font(.system(size: 13, weight: .semibold)).foregroundStyle(.white)
                                .padding(.horizontal, 14).frame(height: 32).background(Ink.teal, in: Capsule())
                        }.buttonStyle(.plain).disabled(!model.canCheck).opacity(model.canCheck ? 1 : 0.5)
                    } else if state.busy {
                        Button("取消") { model.send("desktop-cancel") }
                    } else if state.phase == "prepared" {
                        Indicator(label: "已准备 " + state.cached, ok: true)
                    } else if state.phase == "current" {
                        Indicator(label: "已是最新", ok: true)
                    }
                } else {
                    if available || (state.phase == "failed" && !state.latest.isEmpty) {
                        Button("验证并切换") { model.send("monitor-apply") }
                            .disabled(!model.canCheck || model.updateBusy)
                    }
                    Link(destination: URL(string: "https://github.com/Ray-hola/clash-monitor/releases")!) {
                        Label(available ? "查看新版本" : "查看发布页", systemImage: "arrow.up.right.square")
                            .foregroundStyle(Ink.accent(scheme))
                    }.help("用默认浏览器打开项目的 GitHub Releases")
                }
            }
            VStack(alignment: .leading, spacing: 10) {
                if state.total > 0 {
                    ProgressView(value: Double(state.done), total: Double(state.total))
                    Text("\(state.done / 1_000_000) / \(state.total / 1_000_000) MB")
                        .font(.caption).monospacedDigit().foregroundStyle(.secondary)
                }
                if !state.detail.isEmpty {
                    Text(state.detail).font(.callout)
                        .foregroundColor(state.phase == "failed" ? .orange : .primary)
                        .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                }
                if !desktop {
                    if !model.serviceVersion.isEmpty {
                        Text("常驻保护 " + model.serviceVersion + "    ·    转发组件 " + model.transferVersion +
                             "    ·    网关进程 " + String(model.servicePID))
                            .monospacedDigit().font(.callout).foregroundStyle(.secondary)
                    }
                    Toggle("自动下载并切换签名验证通过的兼容版本", isOn: $model.autoUpgrade)
                        .toggleStyle(.switch).controlSize(.small).disabled(model.interval == 0 || model.switching)
                    Text("仅在控制台打开时自动切换。常驻保护发生变化时保留当前版本，等待手动升级。")
                        .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                HStack(spacing: 9) {
                    if let date = times.checked {
                        Text("上次检查 " + stamp(date))
                    } else {
                        Text("本次启动尚未完成检查")
                    }
                    Spacer()
                    if desktop && !state.previous.isEmpty {
                        Text("备份 " + state.previous).monospacedDigit()
                        if state.previous != state.cached {
                            Button("回滚…") { restoring = true }
                                .disabled(!model.canCheck || state.busy)
                                .confirmationDialog("下次受保护启动时切换到 " + state.previous + "？",
                                                    isPresented: $restoring, titleVisibility: .visible) {
                                    Button("验证并准备回滚") { model.send("desktop-rollback") }
                                    Button("取消", role: .cancel) {}
                                } message: {
                                    Text("将替换待安装版本。当前窗口保持不变。")
                                }
                        }
                    }
                }.font(.system(size: 12)).foregroundStyle(.secondary)
            }.padding(.leading, 61)
        }
    }
}

private struct SantaInstallButton: View {
    @ObservedObject var model: GuardModel
    var body: some View {
        if model.setup.santaRequestUntil != nil {
            Button("取消等待") { model.setup.santaRequestUntil = nil }
        } else if model.santaUpdate.busy || model.switching || model.setup.checkingInstaller {
            ProgressView().controlSize(.small)
        } else {
            Button(SetupState.bundledSanta != nil ? "安装随附的 Santa" : model.firewall ? "下载安装 Santa" : "启用保护并下载安装") {
                model.requestSantaInstall()
            }.buttonStyle(.borderedProminent).disabled(!model.canStartSantaInstall)
        }
    }
}

private struct Enforcement: View {
    @ObservedObject var model: GuardModel
    @AppStorage("AutoProtectOnLaunch") private var autoProtect = true
    private var serviceReady: Bool { model.setup.report?.santa == "ready" }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: ConsoleLayout.sectionGap) {
                VStack(alignment: .leading, spacing: 7) {
                    HStack {
                        SectionTitle("打开 Claude Monitor 时自动自检并监控")
                        Spacer()
                        Toggle("自动自检", isOn: $autoProtect).toggleStyle(.switch).labelsHidden()
                    }
                    Text("网关重新启动时生效。重开控制台会连接原有服务。macOS 可能要求管理员验证。")
                        .foregroundStyle(.secondary).font(.callout)
                }
                HStack(spacing: 15) {
                    Image(systemName: "lock.shield.fill").font(.system(size: 40)).foregroundStyle(Ink.teal.gradient)
                    VStack(alignment: .leading, spacing: 5) {
                        SectionTitle("Santa")
                        Indicator(label: model.santaStatus, ok: serviceReady && model.santaOK)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer()
                    if model.santaMissing {
                        SantaInstallButton(model: model)
                    } else if serviceReady {
                        Button(model.authorizing ? "等待授权…" : (model.santaEnabled ? "复核并修复" : "接入 Santa")) { model.send("santa") }
                            .buttonStyle(.borderedProminent).disabled(model.authorizing || model.fatal)
                    } else {
                        Button("查看设置向导") {
                            model.selectBasic(false)
                            model.selectedPage = .setup
                        }
                    }
                }
                .onAppear { model.refreshSetup() }
                .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in model.refreshSetup() }
                if !serviceReady || !model.santaEnabled {
                    VStack(alignment: .leading, spacing: 9) {
                        SectionTitle("启用 Claude 启动保护")
                        Text("基础网关仅保护从专用入口启动的应用。拦截匹配签名的其他副本、受管桌面版和内置更新检查还需要 Santa。")
                        if !serviceReady {
                            Text("首次接入需要在系统设置中启用端点安全扩展，并允许 Santa Endpoint Security Extension 完全磁盘访问。返回此窗口会自动复查。")
                        }
                        Text("接入后，匹配的 Claude 启动规则对这台 Mac 的所有用户生效。请先确认其他账户不需要直接打开 Claude。")
                        HStack {
                            settings("端点安全扩展", "com.apple.LoginItems-Settings.extension?ExtensionPointIdentifier=com.apple.system_extension.endpoint_security")
                            settings("完全磁盘访问权限", "com.apple.preference.security?Privacy_AllFiles")
                        }
                    }.font(.callout).lineSpacing(2).fixedSize(horizontal: false, vertical: true)
                }
                if model.santaEnabled {
                    VStack(alignment: .leading, spacing: 9) {
                        SectionTitle("更新后自动复核")
                        Indicator(label: model.updateDetail.isEmpty ? "等待系统保护" : model.updateDetail,
                                  ok: model.updateOK && model.santaOK)
                            .fixedSize(horizontal: false, vertical: true)
                        Text("保护开启时自动验证新版签名并修复 Claude Code 入口。桌面版在下次启动时应用更新。")
                            .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                }
                VStack(alignment: .leading, spacing: 18) {
                    SectionTitle("启动方式")
                    row("signature", "检查官方签名", "规则针对 Claude Desktop、Claude Code 和已登记的辅助程序。相同签名的改名副本和新版同样受限。")
                    row("person.crop.circle.badge.checkmark", "使用专用入口", "从概览或 Claude Gateway 打开桌面版。内置 CLI 的下载目录会接入专用组。终端请使用 claude-guard 或已接入的 claude。")
                    row("arrow.triangle.branch", "通过网关联网", "专用组的 TCP 和 UDP 仅允许通过本机 TCP 网关。代理路径或 VPN 必检明确失败时立即阻断，短暂超时会有界重试。")
                }
                VStack(alignment: .leading, spacing: 12) {
                    SectionTitle("系统权限与范围").foregroundStyle(.primary)
                    Text("Santa 需要端点安全扩展与完全磁盘访问权限。监控模式会观察全机程序启动，Claude Monitor 只添加 Claude 规则，不配置云同步。")
                    Text("未签名、改签名、解释器脚本、系统代发和非 TCP / UDP 流量没有完整覆盖。扩展停用时，外部启动可能绕过网关。")
                    if serviceReady && model.santaEnabled {
                        HStack {
                            settings("端点安全扩展", "com.apple.LoginItems-Settings.extension?ExtensionPointIdentifier=com.apple.system_extension.endpoint_security")
                            settings("完全磁盘访问权限", "com.apple.preference.security?Privacy_AllFiles")
                        }
                    }
                }.font(.callout).foregroundStyle(.secondary).lineSpacing(3)
                if !model.message.isEmpty { Text(model.message).font(.callout).textSelection(.enabled) }
            }.pageMargins()
        }
    }
    private func row(_ icon: String, _ title: String, _ body: String) -> some View {
        HStack(alignment: .top, spacing: 14) {
            Image(systemName: icon).font(.title3).foregroundStyle(Ink.teal).frame(width: 24)
            VStack(alignment: .leading, spacing: 5) {
                Text(title).fontWeight(.medium)
                Text(body).font(.callout).foregroundStyle(.secondary).lineSpacing(2).fixedSize(horizontal: false, vertical: true)
            }
        }
    }
    private func settings(_ label: String, _ pane: String) -> some View {
        Button(label) { if let url = URL(string: "x-apple.systempreferences:" + pane) { NSWorkspace.shared.open(url) } }
    }
}

private struct SetupPage: View {
    @ObservedObject var model: GuardModel
    @Environment(\.colorScheme) private var scheme
    @State private var expanded = false
    @State private var aid = ""
    private let vergeID = "io.github.clash-verge-rev.clash-verge-rev"
    private var verge: URL? { NSWorkspace.shared.urlForApplication(withBundleIdentifier: vergeID) }
    private var busy: Bool { model.authorizing || model.setup.activeEnrollment }
    private var canChoose: Bool {
        model.setup.report != nil && !model.requiresSanta && !model.santaOK && !busy
    }

    var body: some View {
        let items = model.setupItems
        let complete = model.setupComplete
        ScrollView {
            VStack(alignment: .leading, spacing: 27) {
                HStack(spacing: 15) {
                    Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 58, height: 58)
                    VStack(alignment: .leading, spacing: 5) {
                        Text(complete ? "设置完成" : items.pending.isEmpty ? "正在检查运行环境" :
                                "还有 \(items.pending.count) 项待处理")
                            .font(.system(size: 21, weight: .semibold)).accessibilityAddTraits(.isHeader)
                        Text(complete ? (model.santaOK ? "网关和 Claude 启动保护均已就绪。" : "基础网关已就绪。请从受保护入口启动应用。") :
                                "返回窗口后自动复查。已通过的项目会收起。")
                            .font(.callout).foregroundStyle(.secondary)
                    }
                    Spacer()
                    if model.setup.checking { ProgressView().controlSize(.small) }
                    Button("重新检测") { aid = ""; model.refreshSetup() }
                        .disabled(busy || model.setup.checking || model.fatal)
                }
                if !items.passed.isEmpty {
                    DisclosureGroup(isExpanded: $expanded) {
                        Text(items.passed.joined(separator: "    ·    "))
                            .font(.callout).foregroundStyle(.secondary).lineSpacing(6)
                            .fixedSize(horizontal: false, vertical: true)
                            .frame(maxWidth: .infinity, alignment: .leading).padding(.top, 8)
                    } label: {
                        Indicator(label: "\(items.passed.count) 项已通过", ok: true)
                    }
                }
                ForEach(items.pending) { item in
                    HStack(alignment: .top, spacing: 13) {
                        Image(systemName: item.id == "vpn" || item.id == "audit" ? "clock" : "circle.dotted")
                            .font(.system(size: 17, weight: .medium)).foregroundStyle(Ink.accent(scheme))
                            .frame(width: 22, height: 24)
                        VStack(alignment: .leading, spacing: 5) {
                            SectionTitle(item.title)
                            Text(item.detail).foregroundStyle(.secondary).font(.system(size: 13))
                                .lineSpacing(3).fixedSize(horizontal: false, vertical: true)
                        }
                        Spacer(minLength: 6)
                        if let action = item.action {
                            control(action).fixedSize().disabled(busy)
                        }
                    }
                }
                if !model.setup.authorizationError.isEmpty && !complete {
                    Text(model.setup.authorizationError).font(.callout).foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                }
                if !aid.isEmpty { Text(aid).font(.callout).textSelection(.enabled) }
                if canChoose {
                    VStack(alignment: .leading, spacing: 6) {
                        Button(model.setup.basic ? "配置 Santa 启动保护" : "仅使用基础网关") {
                            model.selectBasic(!model.setup.basic)
                            if model.setup.basic && !model.firewall { model.send("authorize") }
                        }.buttonStyle(.plain).foregroundStyle(Ink.accent(scheme))
                        Text("基础模式仅保护从专用入口启动的进程，外部直启和内置更新检查需要 Santa。")
                            .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                }
                HStack {
                    if let checked = model.setup.lastChecked {
                        Text("上次检查 " + checked.formatted(date: .omitted, time: .standard))
                            .foregroundStyle(.secondary).font(.callout).monospacedDigit()
                    }
                    Spacer()
                    if complete {
                        Button("进入概览") { model.finishSetup() }.buttonStyle(.borderedProminent)
                    } else {
                        Button("稍后设置") { model.finishSetup() }
                    }
                }
            }.pageMargins()
        }
        .onAppear {
            if model.setup.lastChecked.map({ Date().timeIntervalSince($0) > 2 }) ?? true {
                model.refreshSetup()
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            model.refreshSetup()
        }
        .task {
            while !Task.isCancelled {
                do { try await Task.sleep(nanoseconds: 6_000_000_000) } catch { return }
                guard NSApp.isActive, model.setup.runtime == true else { continue }
                if model.setupItems.pending.contains(where: {
                    ["controller", "config", "listener", "route", "extension", "service", "santa"].contains($0.id)
                }) { model.refreshSetup() }
            }
        }
    }

    @ViewBuilder private func control(_ action: SetupItem.Action) -> some View {
        switch action {
        case .openProxy:
            VStack(alignment: .trailing, spacing: 6) {
                Button("前往代理页面") { model.selectedPage = .proxy }
                    .buttonStyle(.borderedProminent)
                if !model.managed && verge == nil {
                    Link("获取 Clash Verge ↗", destination: URL(string: "https://github.com/clash-verge-rev/clash-verge-rev/releases/latest")!)
                        .font(.caption)
                }
            }
        case .download:
            VStack(alignment: .trailing, spacing: 6) {
                if model.santaMissing {
                    SantaInstallButton(model: model)
                }
                if !model.santaMissing || (SetupState.bundledSanta == nil && model.santaUpdate.phase == "failed") {
                    Link("官方安装包 ↗", destination: URL(string: "https://github.com/northpolesec/santa/releases/latest")!)
                }
            }
        case .openVerge:
            if let url = verge {
                VStack(alignment: .trailing, spacing: 6) {
                    Button("打开 Clash Verge") { NSWorkspace.shared.open(url) }
                    Button("改用内置 Airlock 内核") { model.selectedPage = .proxy }
                        .buttonStyle(.plain)
                        .font(.caption)
                        .foregroundStyle(Ink.accent(scheme))
                }
            } else {
                VStack(alignment: .trailing, spacing: 6) {
                    Button("配置内置 Airlock 内核") { model.selectedPage = .proxy }
                        .buttonStyle(.borderedProminent)
                    Link("获取 Clash Verge ↗", destination: URL(string: "https://github.com/clash-verge-rev/clash-verge-rev/releases/latest")!)
                        .font(.caption)
                }
            }
        case .sample:
            Button("复制配置示例") {
                let sample = """
                listeners:
                  - name: clash-monitor
                    type: mixed
                    listen: 127.0.0.1
                    port: 7893
                    proxy: "替换为纯代理组名"
                """
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(sample, forType: .string)
                aid = "已复制。请在 Clash Verge 中合并到已有的 listeners，避免重复添加端口。"
            }
        case .endpoint:
            settings("端点安全扩展", "com.apple.LoginItems-Settings.extension?ExtensionPointIdentifier=com.apple.system_extension.endpoint_security")
        case .access:
            settings("完全磁盘访问", "com.apple.preference.security?Privacy_AllFiles")
        case .enroll:
            Button(model.firewall ? "接入并核验" : "接入并启用保护") { model.send("santa") }
                .buttonStyle(.borderedProminent)
        case .authorize:
            Button("启用系统保护") { model.send("authorize") }.buttonStyle(.borderedProminent)
        case .resume:
            Button("恢复并检测") { model.send("resume") }
        case .guide:
            Link("安装说明 ↗", destination: URL(string: "https://github.com/Ray-hola/clash-monitor/blob/main/docs/INSTALL.md")!)
        }
    }

    private func settings(_ title: String, _ path: String) -> some View {
        Button(title) { if let url = URL(string: "x-apple.systempreferences:" + path) { NSWorkspace.shared.open(url) } }
    }
}
