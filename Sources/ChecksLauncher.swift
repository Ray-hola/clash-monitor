import AppKit

final class Launcher: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        // Always address our dashboard by exact path; never open Claude directly.
        let dashboard = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Applications/Clash Monitor.app")
        guard FileManager.default.fileExists(atPath: dashboard.path),
              let url = URL(string: "clashforclaude://checks") else {
            showError("找不到 Claude Monitor。请重新安装统一网关。")
            return
        }
        let configuration = NSWorkspace.OpenConfiguration()
        configuration.activates = true
        NSWorkspace.shared.open([url], withApplicationAt: dashboard, configuration: configuration) { _, error in
            DispatchQueue.main.async {
                if let error { self.showError("无法打开检测中心：\(error.localizedDescription)") }
                else { NSApplication.shared.terminate(nil) }
            }
        }
    }

    private func showError(_ message: String) {
        NSApplication.shared.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.messageText = "检测中心未就绪"
        alert.informativeText = message + "\n检测中心已合并到主 App。"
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
