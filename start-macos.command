#!/usr/bin/env bash
set -euo pipefail

export PATH="/opt/homebrew/bin:/usr/local/bin:/Library/Frameworks/Python.framework/Versions/Current/bin:/usr/bin:/bin:$PATH"
REPO_DIR="$(cd "$(dirname "$0")" && pwd)"
PY_BIN=""
for cand in python3.13 python3.12 python3.11 python3.10 /opt/homebrew/bin/python3 /usr/local/bin/python3 /Library/Frameworks/Python.framework/Versions/Current/bin/python3 python3; do
  resolved="$(command -v "$cand" 2>/dev/null || true)"
  if [ -n "$resolved" ] && "$resolved" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1; then
    PY_BIN="$resolved"
    break
  fi
done

if [ -z "$PY_BIN" ]; then
  osascript -e 'display dialog "未检测到 Python 3.10+。请先通过 brew install python 或 python.org 安装 Python 3.10+ 后重试。" buttons {"好"} default button 1 with icon caution with title "SBClaude"' >/dev/null 2>&1 || true
  echo "[SBClaude] Error: Python 3.10+ not found in PATH."
  exit 1
fi

cd "$REPO_DIR"
nohup "$PY_BIN" "$REPO_DIR/core/panel_server.py" >/dev/null 2>&1 &
disown || true
echo "[SBClaude] Protection dashboard launched in background."
