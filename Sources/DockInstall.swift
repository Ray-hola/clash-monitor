import Foundation
import CoreFoundation

let domain = "com.apple.dock" as CFString
let key = "persistent-apps" as CFString
let home = FileManager.default.homeDirectoryForCurrentUser
let entry = home.appendingPathComponent("Applications/Claude Gateway.app", isDirectory: true)
let infoURL = entry.appendingPathComponent("Contents/Info.plist")
guard let info = NSDictionary(contentsOf: infoURL),
      info["CFBundleIdentifier"] as? String == "local.clashforclaude.claude-entry" else {
    fputs("受保护 Dock 入口尚未正确安装\n", stderr); exit(1)
}
guard let existing = CFPreferencesCopyAppValue(key, domain) as? [[String: Any]] else {
    fputs("无法读取现有 Dock 配置，未作更改\n", stderr); exit(1)
}
let stamp = ISO8601DateFormatter().string(from: Date()).replacingOccurrences(of: ":", with: "-")
let backup = home.appendingPathComponent("Library/Application Support/ClashForClaude/backups/dock-\(stamp)")
try FileManager.default.createDirectory(at: backup, withIntermediateDirectories: true)
let original = try PropertyListSerialization.data(fromPropertyList: existing, format: .xml, options: 0)
try original.write(to: backup.appendingPathComponent("persistent-apps.plist"), options: .atomic)
var updated: [[String: Any]] = []
var replaced = false
for tile in existing {
    let data = tile["tile-data"] as? [String: Any] ?? [:]
    let bundle = data["bundle-identifier"] as? String ?? ""
    if ["com.anthropic.claudefordesktop", "local.clashforclaude.claude-entry"].contains(bundle) {
        if !replaced {
            var replacement: [String: Any] = [
                "file-label": "Claude · 受保护入口", "file-type": 41,
                "bundle-identifier": "local.clashforclaude.claude-entry",
                "file-data": ["_CFURLString": entry.absoluteString, "_CFURLStringType": 15]]
            replacement["book"] = try entry.bookmarkData()
            updated.append(["tile-type": "file-tile", "tile-data": replacement])
            replaced = true
        }
    } else {
        updated.append(tile)
    }
}
if !replaced {
    fputs("Dock 中未找到 Claude，未作更改。请把已安装的 Claude Gateway.app 拖入 Dock。\n", stderr)
    exit(1)
}
CFPreferencesSetAppValue(key, updated as CFArray, domain)
guard CFPreferencesAppSynchronize(domain) else {
    fputs("Dock 配置写入未确认，请查看备份：\(backup.path)\n", stderr); exit(1)
}
print("已仅替换 Dock 中 Claude 入口；备份：\(backup.path)")
