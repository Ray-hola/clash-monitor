import AppKit
import SwiftUI
import WebKit

@MainActor final class ChecksModel: ObservableObject {
    @Published var ready = false
    @Published var reason = "等待连接现有网关"
    @Published var port = 0
    var receive: (([String: Any]) -> Void)?
    var showProtection: (() -> Void)?
    private var gateway: [String: Any]?
    private var needsProtection = false
    private var process: Process?
    private var input: Pipe?
    private var output: Pipe?
    private var buffer = Data()

    func startIfNeeded() {
        if process?.isRunning != true { start(0) }
    }

    func start(_ value: Int) {
        stop()
        guard let executable = Bundle.main.executableURL?.deletingLastPathComponent().appendingPathComponent("cfc-checks"),
              FileManager.default.isExecutableFile(atPath: executable.path) else {
            reason = "缺少检测组件"; return
        }
        let task = Process(), input = Pipe(), output = Pipe()
        self.input = input; self.output = output
        task.executableURL = executable
        task.arguments = ["serve", "--port", String(value)]
        task.standardInput = input; task.standardOutput = output; task.standardError = FileHandle.nullDevice
        output.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let bytes = handle.availableData
            Task { @MainActor in
                guard let self, self.process === task else { return }
                self.consume(bytes)
            }
        }
        task.terminationHandler = { [weak self] _ in
            Task { @MainActor in
                guard let self, self.process === task else { return }
                self.ready = false; self.reason = "检测组件已退出，已有结果保留"
                self.receive?(self.status())
            }
        }
        do { try task.run(); process = task; if let gateway { send(gateway) } }
        catch { reason = error.localizedDescription }
    }

    func updateGateway(_ value: [String: Any]) {
        var payload: [String: Any] = ["op": "gateway", "ready": value["ready"] as? Bool ?? false,
            "firewall": value["firewall"] as? Bool ?? false, "manual": value["manual"] as? Bool ?? false,
            "tun": value["tun"] as? Bool ?? false, "vpn": value["vpn"] as? Bool ?? false,
            "managed": value["managed"] as? Bool ?? false,
            "port": value["port"] as? Int ?? 0, "reason": value["reason"] as? String ?? "等待网关状态"]
        if let internalPort = value["internal_port"] as? Int, internalPort > 0 && internalPort <= 65535 {
            payload["internal_port"] = internalPort
        }
        if let internalToken = value["internal_token"] as? String, !internalToken.isEmpty {
            payload["internal_token"] = internalToken
            if !(value["proxy_auth"] is [String: Any]) {
                payload["proxy_auth"] = ["user": "checks", "pass": internalToken]
            }
        }
        if let proxyAuth = value["proxy_auth"] as? [String: Any] {
            payload["proxy_auth"] = proxyAuth
        }
        gateway = payload
        if let gateway { send(gateway) }
    }
    func status() -> [String: Any] { ["event": "status", "ready": ready, "port": port, "reason": reason, "needs_protection": needsProtection] }
    func send(_ value: [String: Any]) {
        guard process?.isRunning == true, var data = try? JSONSerialization.data(withJSONObject: value) else { return }
        data.append(10)
        do { try input?.fileHandleForWriting.write(contentsOf: data) }
        catch { reason = "检测组件连接中断" }
    }
    private func consume(_ bytes: Data) {
        guard !bytes.isEmpty else { return }
        buffer.append(bytes)
        guard buffer.count <= 2097152 else { stop(); reason = "检测响应过大，已暂停"; return }
        while let end = buffer.firstIndex(of: 10) {
            let line = Data(buffer[..<end]); buffer.removeSubrange(...end)
            guard let value = try? JSONSerialization.jsonObject(with: line) as? [String: Any] else { continue }
            if value["event"] as? String == "status" {
                ready = value["ready"] as? Bool ?? false; port = value["port"] as? Int ?? 0
                reason = value["reason"] as? String ?? "等待网关"
                needsProtection = value["needs_protection"] as? Bool ?? false
            }
            receive?(value)
        }
    }
    func stop() {
        output?.fileHandleForReading.readabilityHandler = nil
        try? input?.fileHandleForWriting.close()
        if process?.isRunning == true { process?.terminate() }
        process = nil; input = nil; output = nil; buffer.removeAll(); ready = false
    }
}

@MainActor private final class WeakScriptMessageHandler: NSObject, WKScriptMessageHandler {
    private weak var target: WKScriptMessageHandler?

    init(_ target: WKScriptMessageHandler) {
        self.target = target
        super.init()
    }

    func userContentController(
        _ userContentController: WKUserContentController,
        didReceive message: WKScriptMessage
    ) {
        target?.userContentController(userContentController, didReceive: message)
    }
}

@MainActor final class LocalPages: NSObject, ObservableObject, WKScriptMessageHandler, WKNavigationDelegate, WKUIDelegate {
    let webView: WKWebView
    private weak var model: ChecksModel?
    private let folder: URL
    private var selectedPage = "claude"
    override init() {
        folder = Bundle.main.resourceURL!.appendingPathComponent("ChecksWeb", isDirectory: true)
        let configuration = WKWebViewConfiguration()
        configuration.websiteDataStore = .default() // Fixed persistent store; never clear on TUN changes.
        configuration.preferences.javaScriptCanOpenWindowsAutomatically = false
        webView = WKWebView(frame: .zero, configuration: configuration)
        webView.underPageBackgroundColor = NSColor.windowBackgroundColor
        super.init()
        webView.configuration.userContentController.add(WeakScriptMessageHandler(self), name: "cfc")
        webView.navigationDelegate = self; webView.uiDelegate = self
        webView.allowsLinkPreview = false
    }
    func attach(_ model: ChecksModel) {
        guard self.model == nil else { return }
        self.model = model
        model.receive = { [weak self] value in self?.deliver(value) }
        let script = WKUserScript(source: "window.cfcNativePage = '\(selectedPage)';",
                                  injectionTime: .atDocumentStart, forMainFrameOnly: true)
        webView.configuration.userContentController.addUserScript(script)
        webView.loadFileURL(folder.appendingPathComponent("index.html"), allowingReadAccessTo: folder)
    }
    func select(_ page: String) {
        guard ["claude", "coffee"].contains(page) else { return }
        selectedPage = page
        webView.evaluateJavaScript("window.cfcNativePage = '\(page)'; window.cfcSelectPage && window.cfcSelectPage('\(page)');", completionHandler: nil)
    }
    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) { select(selectedPage) }
    func deliver(_ value: [String: Any]) {
        guard let data = try? JSONSerialization.data(withJSONObject: value), let json = String(data: data, encoding: .utf8) else { return }
        webView.evaluateJavaScript("window.cfcReceive && window.cfcReceive(\(json))", completionHandler: nil)
    }
    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard message.frameInfo.isMainFrame, let url = message.frameInfo.request.url,
              url.isFileURL, url.standardizedFileURL.path.hasPrefix(folder.standardizedFileURL.path + "/"),
              let command = message.body as? [String: Any] else { return }
        if command["op"] as? String == "copy", let value = command["text"] as? String, value.utf8.count < 262144 {
            NSPasteboard.general.clearContents(); NSPasteboard.general.setString(value, forType: .string); return
        }
        if command["op"] as? String == "showProtection" { model?.showProtection?(); return }
        guard let op = command["op"] as? String, ["init", "probe", "cancel", "cache"].contains(op) else { return }
        model?.send(command)
        if command["op"] as? String == "init", let model { deliver(model.status()) }
    }
    func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        let url = navigationAction.request.url
        decisionHandler(url?.isFileURL == true && url!.standardizedFileURL.path.hasPrefix(folder.standardizedFileURL.path + "/") ? .allow : .cancel)
    }
    func webView(_ webView: WKWebView, requestMediaCapturePermissionFor origin: WKSecurityOrigin,
                 initiatedByFrame frame: WKFrameInfo, type: WKMediaCaptureType,
                 decisionHandler: @escaping (WKPermissionDecision) -> Void) { decisionHandler(.deny) }
}

struct LocalWebsite: NSViewRepresentable {
    let view: WKWebView
    func makeNSView(context: Context) -> WKWebView { view }
    func updateNSView(_ view: WKWebView, context: Context) {}
}
struct ChecksPane: View {
    @ObservedObject var model: ChecksModel
    let pages: LocalPages
    var body: some View {
        LocalWebsite(view: pages.webView).frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
