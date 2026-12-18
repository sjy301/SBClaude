#!/usr/bin/env bash
set -euo pipefail

# SBClaude - Safe System Revert Script (macOS)
# Disables SBClaude LaunchAgent autostart and flushes SBClaude PF anchors without deleting any user data.

TARGET_USER="${SUDO_USER:-$USER}"
TARGET_UID="$(id -u "$TARGET_USER" 2>/dev/null || id -u)"
TARGET_HOME="$HOME"
if [ -n "${SUDO_USER:-}" ] && command -v dscl >/dev/null 2>&1; then
  RESOLVED_HOME="$(dscl . -read "/Users/${TARGET_USER}" NFSHomeDirectory 2>/dev/null | awk '{print $2}')"
  if [ -n "$RESOLVED_HOME" ] && [ -d "$RESOLVED_HOME" ]; then
    TARGET_HOME="$RESOLVED_HOME"
  fi
fi

PLIST="$TARGET_HOME/Library/LaunchAgents/com.sbclaude.panel.plist"
if [ -f "$PLIST" ]; then
  if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then
    launchctl bootout "gui/${TARGET_UID}" "$PLIST" >/dev/null 2>&1 || sudo -u "$TARGET_USER" launchctl unload "$PLIST" >/dev/null 2>&1 || true
  else
    launchctl bootout "gui/${TARGET_UID}" "$PLIST" >/dev/null 2>&1 || launchctl unload "$PLIST" >/dev/null 2>&1 || true
  fi
  mv "$PLIST" "${PLIST}.disabled.$(date +%Y%m%d-%H%M%S)"
  echo "[OK] Disabled SBClaude LaunchAgent autostart for ${TARGET_USER} (backed up with .disabled suffix)."
else
  echo "[INFO] No SBClaude LaunchAgent found at $PLIST."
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
