#!/usr/bin/env bash
set -euo pipefail

APP_EXE=""
DATA_ROOT=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --app-exe) APP_EXE="${2:-}"; shift 2 ;;
    --data-root) DATA_ROOT="${2:-}"; shift 2 ;;
    *) shift ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
WORK_DIR="${DATA_ROOT:-$REPO_DIR}"
export PATH="/opt/homebrew/bin:/usr/local/bin:/Library/Frameworks/Python.framework/Versions/Current/bin:$PATH"
PY_BIN=""
for cand in \
  /opt/homebrew/bin/python3.13 /opt/homebrew/bin/python3.12 /opt/homebrew/bin/python3.11 /opt/homebrew/bin/python3.10 /opt/homebrew/bin/python3 \
  /usr/local/bin/python3.13 /usr/local/bin/python3.12 /usr/local/bin/python3.11 /usr/local/bin/python3.10 /usr/local/bin/python3 \
  /Library/Frameworks/Python.framework/Versions/Current/bin/python3 \
  "$(command -v python3 2>/dev/null || true)"; do
  if [ -n "$cand" ] && [ -x "$cand" ] && "$cand" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1; then
    PY_BIN="$cand"
    break
  fi
done
PY_BIN="${PY_BIN:-python3}"
PNG_SRC="$REPO_DIR/assets/claudeguard.png"
APPS_DIR="$HOME/Applications"
mkdir -p "$APPS_DIR"

TMP_ICON_ROOT="$(mktemp -d)"
trap 'rm -rf "$TMP_ICON_ROOT"' EXIT
TMP_ICONSET="$TMP_ICON_ROOT/AppIcon.iconset"
ICNS_FILE="$TMP_ICON_ROOT/AppIcon.icns"
mkdir -p "$TMP_ICONSET"

if [ -f "$PNG_SRC" ] && command -v sips >/dev/null 2>&1 && command -v iconutil >/dev/null 2>&1; then
  for sz in 16 32 128 256 512; do
    sz2=$((sz * 2))
    sips -z "$sz" "$sz" "$PNG_SRC" --out "$TMP_ICONSET/icon_${sz}x${sz}.png" >/dev/null 2>&1 || true
    sips -z "$sz2" "$sz2" "$PNG_SRC" --out "$TMP_ICONSET/icon_${sz}x${sz}@2x.png" >/dev/null 2>&1 || true
  done
  iconutil -c icns "$TMP_ICONSET" -o "$ICNS_FILE" >/dev/null 2>&1 || true
fi

make_app() {
  local app_name="$1"
  local bundle_id="$2"
  local exec_line="$3"
  local lsui="${4:-true}"
  local app_dir="$APPS_DIR/${app_name}.app"
  local lsui_tag="<true/>"
  if [ "$lsui" = "false" ]; then
    lsui_tag="<false/>"
  fi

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
  <key>LSUIElement</key>${lsui_tag}
</dict>
</plist>
EOF

  cat > "$app_dir/Contents/MacOS/launcher" <<EOF
#!/usr/bin/env bash
export PATH="/opt/homebrew/bin:/usr/local/bin:/Library/Frameworks/Python.framework/Versions/Current/bin:/usr/bin:/bin:\$PATH"
cd "${WORK_DIR}"
${exec_line}
EOF
  chmod +x "$app_dir/Contents/MacOS/launcher"
  if [ -f "$ICNS_FILE" ]; then
    cp "$ICNS_FILE" "$app_dir/Contents/Resources/AppIcon.icns"
  fi
  echo "[OK] Created macOS app launcher: $app_dir"
}

if [ -n "$APP_EXE" ] && [ -x "$APP_EXE" ]; then
  make_app "Claude 网络保护台" "com.sbclaude.panel.app" "exec \"${APP_EXE}\"" "false"
  make_app "Claude 桌面版 (安全防护)" "com.sbclaude.desktop.app" "exec \"${APP_EXE}\" --internal-slot_watchdog --launch-default" "true"
else
  make_app "Claude 网络保护台" "com.sbclaude.panel.app" "exec \"${PY_BIN}\" \"$REPO_DIR/core/panel_server.py\"" "true"
  make_app "Claude 桌面版 (安全防护)" "com.sbclaude.desktop.app" "exec \"${PY_BIN}\" \"$REPO_DIR/core/slot_watchdog.py\" --launch-default" "true"
fi

echo "[OK] macOS 启动器已生成至 $APPS_DIR，可直接拖到 Dock 或桌面替身使用（全程无黑框）。"
