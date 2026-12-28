#!/bin/bash
# convert_safari_ext.sh — Wrap the unified MV3 WebExtension for Safari (macOS)
#
# Usage on a Mac with Xcode installed:
#   chmod +x packaging/safari/convert_safari_ext.sh
#   ./packaging/safari/convert_safari_ext.sh
#
# Once built & signed with your Apple Developer ID in Xcode (or DEVELOPER_ID env var),
# Safari loads the exact same background.js, content.js, inject.js, and blocked.html.

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
EXT_SRC="$ROOT_DIR/chrome_extension"
OUT_DIR="$ROOT_DIR/target/safari_ext_xcode"

echo "Converting $EXT_SRC to Safari Web Extension Xcode project..."
rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

xcrun safari-web-extension-converter "$EXT_SRC" \
    --project-location "$OUT_DIR" \
    --app-name "DLP Safari Protection" \
    --bundle-identifier "com.dlpagent.safari" \
    --macos-only \
    --no-open

echo "Xcode project generated at: $OUT_DIR/DLP Safari Protection"
echo "Open in Xcode to sign with your Developer ID Application certificate, or run:"
echo "  xcodebuild -project \"$OUT_DIR/DLP Safari Protection/DLP Safari Protection.xcodeproj\" -scheme \"DLP Safari Protection\" -configuration Release build"
