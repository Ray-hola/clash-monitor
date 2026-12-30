import AppKit

final class Launcher: NSObject, NSApplicationDelegate {
    #if CHROMIUM_PREVIEW
    private let target = "chromium"
    private let title = "Clash Chromium"
    #else
    private let target = "claude"
    private let title = "Claude"
    #endif

    func applicationDidFinishLaunching(_ notification: Notification) {
        // Address the dashboard by exact path so it can enforce the protected launch.
        let dashboard = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Applications/Clash Monitor.app")
        guard FileManager.default.fileExists(atPath: dashboard.path),
              let url = URL(string: "clashforclaude://launch/\(target)") else {
            showError("找不到 Claude Monitor。请重新安装统一网关。")
            return
        }
        let configuration = NSWorkspace.OpenConfiguration()
        configuration.activates = true
        NSWorkspace.shared.open([url], withApplicationAt: dashboard, configuration: configuration) { _, error in
            DispatchQueue.main.async {
                if let error { self.showError("无法打开受保护入口：\(error.localizedDescription)") }
                else { NSApplication.shared.terminate(nil) }
            }
        }
    }

    private func showError(_ message: String) {
        NSApplication.shared.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.messageText = "\(title) 受保护入口未就绪"
        alert.informativeText = message
        alert.addButton(withTitle: "关闭")
        alert.runModal()
        NSApplication.shared.terminate(nil)
    }
}

let app = NSApplication.shared
let delegate = Launcher()
app.delegate = delegate
app.setActivationPolicy(.accessory)
app.run()
