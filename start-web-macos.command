#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
nohup python3 "$ROOT/core/panel_server.py" --browser >/dev/null 2>&1 &
echo "[SBClaude] Lite Web Edition started -> http://127.0.0.1:18865/"
