#!/usr/bin/env bash
# scripts/view_logs.sh — Muestra los logs del servidor remoto

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source <(grep -v '^#' "$BASE_DIR/conf/deploy.env" | sed 's/"//g') 2>/dev/null || true

DO_IP="${DO_DROPLET_IP:-}"
DO_USER="${DO_SSH_USER:-root}"
DO_KEY="${DO_SSH_KEY:-$HOME/.ssh/id_rsa}"
DO_KEY_EXPANDED="${DO_KEY/#\~/$HOME}"

[[ -n "$DO_IP" ]] || { echo "ERROR: Configura DO_DROPLET_IP"; exit 1; }

echo "📊 Logs de DVDcoin en $DO_IP (Ctrl+C para salir)..."
echo "─────────────────────────────────────────────────"
ssh -i "$DO_KEY_EXPANDED" "$DO_USER@$DO_IP" \
  "tail -f /var/log/dvdcoin/out.log /var/log/dvdcoin/err.log 2>/dev/null || \
   journalctl -u dvdcoin -f 2>/dev/null || \
   echo 'No se encuentran logs'"
