#!/bin/bash
# Materialize a clean stable tree, independent of the in-progress migration.
set -euo pipefail
cd "$(dirname "$0")/../.."
stage="$(bash scripts/stable-063/build.sh --source-only | tail -1)"
[[ "$stage" = "$PWD"/build/verification/stable-063-* && -f "$stage/build.sh" ]]
bundle="$(mktemp -d "$PWD/build/verification/stable-064-XXXXXXXX")"
mv "$stage" "$bundle/base"
patch -s -d "$bundle/base" -p1 < scripts/stable-064/performance.patch
cp scripts/stable-064/pf_reader.c "$bundle/base/Sources/"
cp scripts/stable-064/build.rs "$bundle/base/checks-rs/"
cp scripts/stable-064/{preview.swift,pfbench.py,routing_bench.py,uibench.sh} "$bundle/"
cd "$bundle/base"
/usr/bin/python3 -IB - <<'PY'
from pathlib import Path
p=Path("build.sh")
s=p.read_text()
assert s.count("CFBundleShortVersionString='0.6.3'")==s.count("CFBundleVersion='49'")==3
assert s.count(" Sources/route_snapshot.c -o ")==1
p.write_text(s.replace("CFBundleShortVersionString='0.6.3'","CFBundleShortVersionString='0.6.4'").replace(
    "CFBundleVersion='49'","CFBundleVersion='50'").replace(
    ' Sources/route_snapshot.c -o ', ' Sources/route_snapshot.c Sources/pf_reader.c -o '))
PY
echo "$bundle"
if [[ "${1:-}" = --source-only ]]; then exit 0; fi
CFC_PUBLIC_RELEASE=1 CARGO_BUILD_JOBS=2 /bin/bash build.sh
cp "build/Clash Monitor.app/Contents/Frameworks/CMStatus.dylib" "$bundle/"
