#!/usr/bin/env bash
# scripts/backup_dbs.sh — Descarga las DBs del servidor remoto

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source <(grep -v '^#' "$BASE_DIR/conf/deploy.env" | sed 's/"//g') 2>/dev/null || true

DO_IP="${DO_DROPLET_IP:-}"
DO_USER="${DO_SSH_USER:-root}"
DO_KEY="${DO_SSH_KEY:-$HOME/.ssh/id_rsa}"
DO_KEY_EXPANDED="${DO_KEY/#\~/$HOME}"

[[ -n "$DO_IP" ]] || { echo "ERROR: Configura DO_DROPLET_IP"; exit 1; }

BACKUP_DIR="$BASE_DIR/data/backups/$(date +%Y%m%d_%H%M%S)"
mkdir -p "$BACKUP_DIR"

echo "💾 Descargando bases de datos desde $DO_IP..."
for db in users rights transactions stats opo messages; do
  scp -i "$DO_KEY_EXPANDED" \
    "$DO_USER@$DO_IP:/home/dvdcoin/app/data/${db}.db" \
    "$BACKUP_DIR/${db}.db" 2>/dev/null && \
    echo "  ✓ $db.db" || echo "  - $db.db (no encontrado)"
done

echo ""
echo "✓ Backup guardado en: $BACKUP_DIR"
ls -lh "$BACKUP_DIR"
