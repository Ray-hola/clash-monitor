#!/bin/bash
# Build the maintenance line separately. Never replace an installed bundle or
# run a clean in the working tree (which also contains the 0.7 migration).
set -euo pipefail
cd "$(dirname "$0")/../.."
mkdir -p build/verification
stage="$(mktemp -d "$PWD/build/verification/stable-063-XXXXXXXX")"
git archive 181a0575e59a9219c099ab3cfafdbfd9cf0448f1 | tar -x -C "$stage"
cp Sources/{guard,firewall_watch,failover,desktop_update,claude_updates,claude_runtime}.py Sources/route_snapshot.c "$stage/Sources/"
cp tests/test_{continuous_audit,guard,desktop_update,santa,failover}.py tests/run_gateway_pressure.py "$stage/tests/"
patch -s -d "$stage" -p1 < scripts/stable-063/native-update.patch
cd "$stage"
/usr/bin/python3 -IB - <<'PY'
from pathlib import Path
p = Path('build.sh')
s = p.read_text()
assert s.count("CFBundleShortVersionString='0.6.2'") == s.count("CFBundleVersion='48'") == 3
assert s.count(' Sources/status.c -o ') == 1
s = s.replace("CFBundleShortVersionString='0.6.2'", "CFBundleShortVersionString='0.6.3'")
s = s.replace("CFBundleVersion='48'", "CFBundleVersion='49'")
p.write_text(s.replace(' Sources/status.c -o ', ' Sources/status.c Sources/route_snapshot.c -o '))
PY
echo "$stage"
if [[ "${1:-}" = --source-only ]]; then exit 0; fi
CFC_PUBLIC_RELEASE=1 /bin/bash build.sh
