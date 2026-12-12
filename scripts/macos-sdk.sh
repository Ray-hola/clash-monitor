#!/bin/bash
# Keep the native tests and release build on the same toolchain.
set -euo pipefail
SDK="${SDKROOT:-}"
if [ -z "$SDK" ]; then
    SDK="/Library/Developer/CommandLineTools/SDKs/MacOSX26.5.sdk"
    if [ ! -d "$SDK" ]; then
        SDK="$(/usr/bin/xcrun --sdk macosx --show-sdk-path)"
    fi
fi
printf '%s\n' "$SDK"
