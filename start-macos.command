#!/usr/bin/env bash
set -euo pipefail

export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:$PATH"
REPO_DIR="$(cd "$(dirname "$0")" && pwd)"
PY_BIN="$(command -v python3 || true)"

if [ -z "$PY_BIN" ]; then
  osascript -e 'display dialog "Python 3.10+ 未安装。请先通过 brew install python 或 python.org 安装 Python 3 后重试。" buttons {"好"} default button 1 with icon caution with title "SBClaude"' >/dev/null 2>&1 || true
  echo "[SBClaude] Error: python3 not found in PATH."
  exit 1
fi

cd "$REPO_DIR"
nohup "$PY_BIN" "$REPO_DIR/core/panel_server.py" >/dev/null 2>&1 &
disown || true
echo "[SBClaude] Protection dashboard launched in background."
