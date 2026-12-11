#!/usr/bin/env bash
set -euo pipefail

# Usage: create_dmg.sh <bin_dir> <icon_png> <output_dmg> <version>
BIN_DIR="$1"
ICON_PNG="$2"
OUTPUT_DMG="$3"
VERSION="${4:-0.1.0}"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

APP_DIR="$WORK_DIR/dmg/rMule.app"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"

# Copy binaries (rmuled sits next to rmule so auto-spawn works out of the box)
cp "$BIN_DIR/rmule" "$APP_DIR/Contents/MacOS/rmule"
cp "$BIN_DIR/rmuled" "$APP_DIR/Contents/MacOS/rmuled"
cp "$BIN_DIR/rmule-cli" "$APP_DIR/Contents/MacOS/rmule-cli"
chmod +x "$APP_DIR/Contents/MacOS/rmule" "$APP_DIR/Contents/MacOS/rmuled" "$APP_DIR/Contents/MacOS/rmule-cli"

# Build multi-resolution .icns using built-in sips + iconutil
ICONSET="$WORK_DIR/rMule.iconset"
mkdir -p "$ICONSET"
for sz in 16 32 128 256 512; do
  sips -z "$sz" "$sz" "$ICON_PNG" --out "$ICONSET/icon_${sz}x${sz}.png" >/dev/null
  sz2=$((sz * 2))
  if [ "$sz2" -le 512 ]; then
    sips -z "$sz2" "$sz2" "$ICON_PNG" --out "$ICONSET/icon_${sz}x${sz}@2x.png" >/dev/null
  fi
done
iconutil -c icns "$ICONSET" -o "$APP_DIR/Contents/Resources/rMule.icns"

# Write macOS Info.plist
cat > "$APP_DIR/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleDisplayName</key>
  <string>rMule</string>
  <key>CFBundleExecutable</key>
  <string>rmule</string>
  <key>CFBundleIconFile</key>
  <string>rMule</string>
  <key>CFBundleIdentifier</key>
  <string>org.rmule.rMule</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>rMule</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
  <key>CFBundleVersion</key>
  <string>${VERSION}</string>
  <key>LSMinimumSystemVersion</key>
  <string>11.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>CFBundleURLTypes</key>
  <array>
    <dict>
      <key>CFBundleURLName</key>
      <string>eD2K Link</string>
      <key>CFBundleURLSchemes</key>
      <array>
        <string>ed2k</string>
        <string>magnet</string>
      </array>
    </dict>
  </array>
</dict>
</plist>
EOF

# Ad-hoc sign bundle so macOS Gatekeeper / local launch stays clean
codesign --force --deep --sign - "$APP_DIR" || true

# Add /Applications drag-to-install link
ln -s /Applications "$WORK_DIR/dmg/Applications"

mkdir -p "$(dirname "$OUTPUT_DMG")"
rm -f "$OUTPUT_DMG"
hdiutil create -volname "rMule" -srcfolder "$WORK_DIR/dmg" -ov -format UDZO "$OUTPUT_DMG"
echo "Created macOS DMG: $OUTPUT_DMG"
