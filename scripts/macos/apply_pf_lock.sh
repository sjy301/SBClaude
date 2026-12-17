#!/usr/bin/env bash
set -euo pipefail

# Hardened macOS Packet Filter (PF) anchor lock for a SBClaude slot.
# Blocks direct unproxied outbound traffic to Anthropic IPv4/IPv6 ranges,
# QUIC UDP/443, and WebRTC STUN/TURN UDP ports while keeping local proxy loopback intact.
#
# Usage:
#   sudo bash apply_pf_lock.sh <slot_id> <allowed_port>
#   sudo bash apply_pf_lock.sh <slot_id> <allowed_port> --remove

if [ "$#" -lt 2 ]; then
  echo "Usage: sudo bash $0 <slot_id> <allowed_port> [--remove]"
  exit 1
fi

SLOT_ID="$1"
ALLOWED_PORT="$2"
REMOVE_MODE="${3:-}"

if ! [[ "$SLOT_ID" =~ ^[a-z0-9][a-z0-9_-]{1,23}$ ]]; then
  echo "Error: invalid slot_id '$SLOT_ID'"
  exit 1
fi
if ! [[ "$ALLOWED_PORT" =~ ^[0-9]+$ ]] || [ "$ALLOWED_PORT" -lt 1024 ] || [ "$ALLOWED_PORT" -gt 65535 ]; then
  echo "Error: allowed_port must be 1024-65535"
  exit 1
fi
if [ "$(id -u)" -ne 0 ]; then
  echo "Error: please run with sudo."
  exit 1
fi

ANCHOR="sbclaude/${SLOT_ID}"
ANCHOR_FILE="/etc/pf.anchors/sbclaude.${SLOT_ID}"
PF_CONF="/etc/pf.conf"

if [ "$REMOVE_MODE" = "--remove" ]; then
  pfctl -a "$ANCHOR" -F all >/dev/null 2>&1 || true
  if [ -f "$ANCHOR_FILE" ]; then
    printf '# disabled by SBClaude --remove\n' > "$ANCHOR_FILE"
  fi
  echo "[OK] Flushed PF anchor $ANCHOR (marked disabled at $ANCHOR_FILE)."
  exit 0
fi

# Ensure /etc/pf.conf actually hooks `anchor "sbclaude/*"` and loads this slot's anchor file on reload/boot!
if [ -f "$PF_CONF" ] && ! grep -q 'anchor "sbclaude/\*"' "$PF_CONF"; then
  STAMP="$(date +%Y%m%d-%H%M%S)"
  cp "$PF_CONF" "${PF_CONF}.sbclaude.bak.${STAMP}"
  printf '\n# SBClaude anchor hook\nanchor "sbclaude/*"\n' >> "$PF_CONF"
  echo "[OK] Hooked anchor \"sbclaude/*\" into $PF_CONF (backup: ${PF_CONF}.sbclaude.bak.${STAMP})."
fi

mkdir -p /etc/pf.anchors
cat > "$ANCHOR_FILE" <<EOF
# SBClaude PF anchor for slot ${SLOT_ID}
# 1) Always allow local loopback proxy 127.0.0.1:${ALLOWED_PORT}
pass out quick on lo0 proto tcp to 127.0.0.1 port ${ALLOWED_PORT}
# 2) Block direct unproxied connections to Anthropic dedicated IPv4 & IPv6 CIDRs (proxy server traffic is unaffected)
block out quick inet to { 160.79.104.0/21, 153.61.208.0/20, 153.61.224.0/22, 34.50.145.103/32 }
block out quick inet6 to 2607:6bc0::/48
# 3) Block common WebRTC STUN/TURN UDP ports (Anthropic UDP/443 is already blocked by rules #2 above;
#    avoid blocking host-wide UDP/443 so Hysteria2/TUIC proxies and video calls stay unaffected)
block out quick proto udp to any port { 3478, 3479, 5349, 19302, 19305 }
EOF

LOAD_LINE="load anchor \"${ANCHOR}\" from \"${ANCHOR_FILE}\""
if [ -f "$PF_CONF" ] && ! grep -Fq "$LOAD_LINE" "$PF_CONF"; then
  printf '%s\n' "$LOAD_LINE" >> "$PF_CONF"
  pfctl -f "$PF_CONF" >/dev/null 2>&1 || true
fi

pfctl -a "$ANCHOR" -f "$ANCHOR_FILE"
pfctl -e >/dev/null 2>&1 || true
echo "[OK] Loaded macOS PF anchor $ANCHOR -> allowing 127.0.0.1:${ALLOWED_PORT}, blocking direct Anthropic IPv4/IPv6 + QUIC + WebRTC STUN UDP."
