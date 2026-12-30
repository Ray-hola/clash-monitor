set -euo pipefail
D="$1"
E="$(cd "$(dirname "$0")" && pwd)"
cd "$E/base"
export SDKROOT="$(/bin/bash scripts/macos-sdk.sh)" MACOSX_DEPLOYMENT_TARGET=13.0
for v in 063 064; do
 dir="$E/ui$v"; mkdir -p "$dir"
 original="$D/base"; if [ "$v" = 064 ]; then original="$E/base"; fi
 cp "$original"/Sources/{App,Setup,ChecksApp,ConsoleView}.swift "$dir/"
 sed -i '' 's/private struct Dashboard: View/struct Dashboard: View/' "$dir/ConsoleView.swift"
 sed -i '' 's/@main struct ClashForClaudeApp/struct ClashForClaudeApp/;s/private func consume(_ data: Data)/func consume(_ data: Data)/;s/selectedPage == .protection \&\& NSApp.occlusionState.contains(.visible)/selectedPage == .protection \&\& measureVisible/;s/time: Date.timeIntervalSinceReferenceDate/time: measureTime/;s/now: Date.timeIntervalSinceReferenceDate/now: measureTime/' "$dir/App.swift"
 echo '@MainActor var measureVisible = false' >> "$dir/App.swift"
 echo '@MainActor var measureTime = 1000.0' >> "$dir/App.swift"
 sed '/func frame(_ n:Int) throws {/a\
            measureTime += 0.5
' "$E/preview.swift" > "$dir/Test.swift"
 /usr/bin/xcrun swiftc -sdk "$SDKROOT" -parse-as-library -O -target arm64-apple-macosx13.0 "$dir/"*.swift -o "$dir/benchmark" -framework SwiftUI -framework AppKit -framework WebKit
 echo "$v compiled"
done
