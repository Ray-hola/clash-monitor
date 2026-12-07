import SwiftUI

enum ConsoleTheme {
    static let background = Color(red: 17/255.0, green: 22/255.0, blue: 26/255.0)
    static let surface = Color(red: 28/255.0, green: 35/255.0, blue: 41/255.0)
    static let raised = Color(red: 34/255.0, green: 44/255.0, blue: 51/255.0)
    static let text = Color(red: 228/255.0, green: 233/255.0, blue: 237/255.0)
    static let muted = Color(red: 145/255.0, green: 160/255.0, blue: 170/255.0)
    static let accent = Color(red: 85/255.0, green: 214/255.0, blue: 170/255.0)
    static let warning = Color(red: 233/255.0, green: 178/255.0, blue: 127/255.0)
    static let line = Color(red: 48/255.0, green: 56/255.0, blue: 63/255.0)
}

struct ConsoleButtonStyle: ButtonStyle {
    var prominent = false
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(.system(size: 12, weight: .medium))
            .foregroundStyle(prominent ? ConsoleTheme.background : ConsoleTheme.text)
            .frame(minHeight: 18)
            .padding(.horizontal, 12).padding(.vertical, 8)
            .background(prominent ? ConsoleTheme.accent : ConsoleTheme.raised, in: RoundedRectangle(cornerRadius: 7))
            .overlay(RoundedRectangle(cornerRadius: 7).strokeBorder(ConsoleTheme.line))
            .opacity(!enabled ? 0.4 : (configuration.isPressed ? 0.75 : 1))
    }
}

extension View {
    func consoleCard() -> some View {
        padding(18).background(ConsoleTheme.surface, in: RoundedRectangle(cornerRadius: 12))
            .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(ConsoleTheme.line))
    }
}

enum ConsolePage: String, CaseIterable, Identifiable {
    case protection = "保护状态"
    case claude = "Claude 检测"
    case coffee = "网络连通"
    var id: String { rawValue }
    var detectionKey: String { self == .coffee ? "coffee" : "claude" }
}

struct ConsoleView<Overview: View>: View {
    @Binding var page: ConsolePage
    @ObservedObject var checks: ChecksModel
    @StateObject private var pages = LocalPages()
    @State private var openedChecks = false
    let overview: Overview

    init(page: Binding<ConsolePage>, checks: ChecksModel, @ViewBuilder overview: () -> Overview) {
        _page = page
        self.checks = checks
        self.overview = overview()
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 20) {
                Picker("控制台内容", selection: $page) {
                    ForEach(ConsolePage.allCases) { item in Text(item.rawValue).tag(item) }
                }.pickerStyle(.segmented).labelsHidden().frame(width: 380, alignment: .leading)
                Spacer(minLength: 10)
            }.padding(.horizontal, 26).padding(.vertical, 14)
            Divider()
            ZStack {
                overview
                    .opacity(page == .protection ? 1 : 0)
                    .allowsHitTesting(page == .protection)
                    .accessibilityHidden(page != .protection)
                if openedChecks {
                    ChecksPane(model: checks, pages: pages)
                        .opacity(page == .protection ? 0 : 1)
                        .allowsHitTesting(page != .protection)
                        .accessibilityHidden(page == .protection)
                }
            }.frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .frame(minWidth: 720, minHeight: 700)
        .background(ConsoleTheme.background)
        .foregroundStyle(ConsoleTheme.text)
        .tint(ConsoleTheme.accent)
        .preferredColorScheme(.dark)
        .onAppear { select(page) }
        .onChange(of: page) { select($0) }
    }

    private func select(_ page: ConsolePage) {
        guard page != .protection else { return }
        openedChecks = true
        checks.startIfNeeded()
        pages.select(page.detectionKey)
        pages.attach(checks)
    }
}
