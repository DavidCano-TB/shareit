#!/usr/bin/env bash
# scripts/remote_restart.sh — Reinicia DVDcoin en el servidor remoto

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source <(grep -v '^#' "$BASE_DIR/conf/deploy.env" | sed 's/"//g') 2>/dev/null || true

DO_IP="${DO_DROPLET_IP:-}"
DO_USER="${DO_SSH_USER:-root}"
DO_KEY="${DO_SSH_KEY:-$HOME/.ssh/id_rsa}"
DO_KEY_EXPANDED="${DO_KEY/#\~/$HOME}"

[[ -n "$DO_IP" ]] || { echo "ERROR: Configura DO_DROPLET_IP en conf/deploy.env"; exit 1; }

echo "🔄 Reiniciando DVDcoin en $DO_IP..."
ssh -i "$DO_KEY_EXPANDED" "$DO_USER@$DO_IP" "supervisorctl restart dvdcoin && supervisorctl status dvdcoin"
echo "✓ Reiniciado"
