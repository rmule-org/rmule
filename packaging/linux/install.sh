#!/usr/bin/env bash
set -euo pipefail

PREFIX="${PREFIX:-$HOME/.local}"
BIN_DIR="$PREFIX/bin"
APP_DIR="$PREFIX/share/applications"
ICON_DIR="$PREFIX/share/icons/hicolor/512x512/apps"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

mkdir -p "$BIN_DIR" "$APP_DIR" "$ICON_DIR"

for bin in rmule rmuled rmule-cli; do
  if [ -f "$SCRIPT_DIR/$bin" ]; then
    install -m 755 "$SCRIPT_DIR/$bin" "$BIN_DIR/$bin"
  fi
done

install -m 644 "$SCRIPT_DIR/rmule-app-icon.png" "$ICON_DIR/rmule.png"
install -m 644 "$SCRIPT_DIR/org.rmule.rMule.desktop" "$APP_DIR/org.rmule.rMule.desktop"

if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$APP_DIR" || true
fi

echo "Installed rMule into $PREFIX (make sure $BIN_DIR is in your PATH)."
