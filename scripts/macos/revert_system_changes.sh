#!/usr/bin/env bash
set -euo pipefail

# SBClaude - Safe System Revert Script (macOS)
# Disables SBClaude LaunchAgent autostart and flushes SBClaude PF anchors without deleting any user data.

PLIST="$HOME/Library/LaunchAgents/com.sbclaude.panel.plist"
if [ -f "$PLIST" ]; then
  launchctl unload "$PLIST" >/dev/null 2>&1 || true
  mv "$PLIST" "${PLIST}.disabled.$(date +%Y%m%d-%H%M%S)"
  echo "[OK] Disabled SBClaude LaunchAgent autostart (backed up with .disabled suffix)."
else
  echo "[INFO] No SBClaude LaunchAgent found."
fi

if [ "$(id -u)" -eq 0 ]; then
  if [ -d /etc/pf.anchors ]; then
    for af in /etc/pf.anchors/sbclaude.*; do
      [ -e "$af" ] || continue
      slot="${af##*.}"
      pfctl -a "sbclaude/${slot}" -F all >/dev/null 2>&1 || true
      printf '# disabled by SBClaude revert\n' > "$af"
      echo "[OK] Flushed PF anchor sbclaude/${slot}"
    done
  fi
else
  echo "[INFO] To also flush optional macOS PF anchors, re-run with: sudo bash $0"
fi

echo "[DONE] System changes safely reverted (all local slots/ and *-archive-* backups preserved)."
