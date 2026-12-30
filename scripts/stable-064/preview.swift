import Foundation
import Combine
import AppKit
import SwiftUI

@main struct UIMeasure {
    @MainActor static func main() throws {
        _ = NSApplication.shared
        NSApp.setActivationPolicy(.prohibited)
        let prefs = UserDefaults(suiteName: "cm-test-" + UUID().uuidString)!
        let model = GuardModel(preferences: prefs)
        // Never launch a gateway, installer or other application in the test.
        let view = NSHostingView(rootView: Dashboard(model: model))
        view.frame = NSRect(x:0, y:0, width:930, height:670)
        let window = NSWindow(contentRect: view.bounds, styleMask:.borderless,
                              backing:.buffered, defer:false)
        window.contentView = view
        var events = 0
        let sub = model.objectWillChange.sink { _ in events += 1 }
        var data = ["event":"status", "ready":true, "manual":false, "firewall":true, "tun":true, "vpn":true,
                    "port":55065, "outside_claude":0, "audited_processes":4, "connections":8] as [String:Any]
        func frame(_ n:Int) throws {
            data["upload"] = n * 100
            data["download"] = n * 1024
            data["latency"] = 50 + n % 10
            let raw = try JSONSerialization.data(withJSONObject:data) + Data([10])
            model.consume(raw)
            view.layoutSubtreeIfNeeded()
            RunLoop.main.run(until: Date().addingTimeInterval(0.002))
        }
        withExtendedLifetime(sub) {
            for active in [false,true] {
                for loaded in [false,true] {
                    measureVisible = active
                    for _ in 0..<10 { try! frame(0) }
                    let before = events
                    let start = clock()
                    for i in 1...100 { autoreleasepool { try! frame(loaded ? i : 0) } }
                    let ms = Double(clock()-start) * 1000 / Double(CLOCKS_PER_SEC)
                    print("visible=\(active) busy=\(loaded) cpu_ms=\(ms) model_changes=\(events-before)")
                }
            }
            data["ready"] = false
            try! frame(0)
            precondition(!model.ready)
            print("safety=immediate")
        }
    }
}
