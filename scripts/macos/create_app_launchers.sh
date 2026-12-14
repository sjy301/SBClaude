#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
PY_BIN="$(command -v python3 || echo /usr/bin/python3)"
PNG_SRC="$REPO_DIR/assets/claudeguard.png"
APPS_DIR="$HOME/Applications"
mkdir -p "$APPS_DIR"

TMP_ICONSET="$(mktemp -d)/AppIcon.iconset"
ICNS_FILE="$(dirname "$TMP_ICONSET")/AppIcon.icns"
mkdir -p "$TMP_ICONSET"

if [ -f "$PNG_SRC" ] && command -v sips >/dev/null 2>&1 && command -v iconutil >/dev/null 2>&1; then
  for sz in 16 32 64 128 256; do
    sips -z "$sz" "$sz" "$PNG_SRC" --out "$TMP_ICONSET/icon_${sz}x${sz}.png" >/dev/null 2>&1 || true
  done
  iconutil -c icns "$TMP_ICONSET" -o "$ICNS_FILE" >/dev/null 2>&1 || true
fi

make_app() {
  local app_name="$1"
  local bundle_id="$2"
  local py_cmd="$3"
  local app_dir="$APPS_DIR/${app_name}.app"

  mkdir -p "$app_dir/Contents/MacOS" "$app_dir/Contents/Resources"
  cat > "$app_dir/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>${app_name}</string>
  <key>CFBundleDisplayName</key><string>${app_name}</string>
  <key>CFBundleIdentifier</key><string>${bundle_id}</string>
  <key>CFBundleVersion</key><string>1.0</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleExecutable</key><string>launcher</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>LSUIElement</key><true/>
</dict>
</plist>
EOF

  cat > "$app_dir/Contents/MacOS/launcher" <<EOF
#!/usr/bin/env bash
export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:\$PATH"
PY="\$(command -v python3 || echo '${PY_BIN}')"
cd "${REPO_DIR}"
exec "\$PY" ${py_cmd}
EOF
  chmod +x "$app_dir/Contents/MacOS/launcher"
  if [ -f "$ICNS_FILE" ]; then
    cp "$ICNS_FILE" "$app_dir/Contents/Resources/AppIcon.icns"
  fi
  echo "[OK] Created macOS app launcher: $app_dir"
}

make_app "Claude 网络保护台" "com.sbclaude.panel.app" "\"$REPO_DIR/core/panel_server.py\""
make_app "Claude 桌面版 (安全防护)" "com.sbclaude.desktop.app" "\"$REPO_DIR/core/slot_watchdog.py\" --launch-default"

echo "[OK] macOS 启动器已生成至 $APPS_DIR，可直接拖到 Dock 或桌面替身使用（全程无黑框）。"
