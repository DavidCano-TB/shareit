#!/usr/bin/env bash
# =============================================================================
# DVDcoin Bank — Script de despliegue en DigitalOcean
# Uso: bash scripts/deploy_digitalocean.sh
# Requiere haber ejecutado setup_wizard.py primero
# =============================================================================

set -euo pipefail

GOLD='\033[93m'
GREEN='\033[92m'
RED='\033[91m'
CYAN='\033[96m'
DIM='\033[2m'
RESET='\033[0m'
BOLD='\033[1m'

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="$BASE_DIR/conf/deploy.env"

banner() {
  echo -e "${GOLD}${BOLD}"
  echo "╔══════════════════════════════════════════════════════════════╗"
  echo "║      DVDcoin Bank — Despliegue DigitalOcean                  ║"
  echo "╚══════════════════════════════════════════════════════════════╝"
  echo -e "${RESET}"
}

die() { echo -e "${RED}✗ ERROR: $1${RESET}" >&2; exit 1; }
ok()  { echo -e "${GREEN}✓ $1${RESET}"; }
info(){ echo -e "${CYAN}  $1${RESET}"; }
step(){ echo -e "\n${GOLD}${BOLD}━━━ $1 ━━━${RESET}"; }

# ── Cargar configuración ──────────────────────────────────────────────────────
load_config() {
  [[ -f "$ENV_FILE" ]] || die "No se encontró conf/deploy.env. Ejecuta: python setup_wizard.py"
  
  # shellcheck disable=SC1090
  set -a
  source <(grep -v '^#' "$ENV_FILE" | sed 's/"//g')
  set +a
  
  DO_IP="${DO_DROPLET_IP:-}"
  DO_USER="${DO_SSH_USER:-root}"
  DO_KEY="${DO_SSH_KEY:-$HOME/.ssh/id_rsa}"
  REMOTE_PORT="${PORT:-8000}"
  APP_DOMAIN="${DOMAIN:-}"
  
  [[ -n "$DO_IP" ]] || die "DO_DROPLET_IP no configurado. Ejecuta: python setup_wizard.py"
}

# ── Verificar conexión SSH ─────────────────────────────────────────────────────
check_ssh() {
  step "Verificando conexión SSH"
  info "Conectando a $DO_USER@$DO_IP ..."
  
  DO_KEY_EXPANDED="${DO_KEY/#\~/$HOME}"
  
  if ssh -i "$DO_KEY_EXPANDED" -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new \
     "$DO_USER@$DO_IP" "echo ok" &>/dev/null; then
    ok "Conexión SSH exitosa"
    SSH_CMD="ssh -i $DO_KEY_EXPANDED -o StrictHostKeyChecking=accept-new $DO_USER@$DO_IP"
    SCP_CMD="scp -i $DO_KEY_EXPANDED -o StrictHostKeyChecking=accept-new"
  else
    die "No se puede conectar a $DO_IP. Verifica la IP y la clave SSH."
  fi
}

# ── Instalar sistema en el servidor ──────────────────────────────────────────
setup_server() {
  step "Configurando servidor (primera vez)"
  
  $SSH_CMD bash << 'REMOTE'
set -e
export DEBIAN_FRONTEND=noninteractive

# Actualizar sistema
apt-get update -qq && apt-get upgrade -y -qq

# Instalar dependencias del sistema
apt-get install -y -qq python3.11 python3.11-venv python3-pip git \
  supervisor curl unzip sqlite3 ufw fail2ban

# Instalar Caddy (HTTPS automático)
if ! command -v caddy &>/dev/null; then
  apt-get install -y -qq debian-keyring debian-archive-keyring apt-transport-https
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | \
    gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' | \
    tee /etc/apt/sources.list.d/caddy-stable.list
  apt-get update -qq && apt-get install -y -qq caddy
fi

# Crear usuario dvdcoin
if ! id dvdcoin &>/dev/null; then
  useradd -m -s /bin/bash dvdcoin
fi

# Directorios
mkdir -p /home/dvdcoin/{app,backups,logs}
chown -R dvdcoin:dvdcoin /home/dvdcoin/

# Logs
mkdir -p /var/log/dvdcoin
chown dvdcoin:dvdcoin /var/log/dvdcoin

echo "SERVER_READY"
REMOTE
  
  ok "Servidor configurado"
}

# ── Empaquetar la aplicación ──────────────────────────────────────────────────
package_app() {
  step "Empaquetando aplicación"
  
  cd "$BASE_DIR"
  TIMESTAMP=$(date +%Y%m%d_%H%M%S)
  PACKAGE="/tmp/dvdcoin_${TIMESTAMP}.tar.gz"
  
  tar czf "$PACKAGE" \
    --exclude='./venv' \
    --exclude='./__pycache__' \
    --exclude='./.git' \
    --exclude='./data/*.db' \
    --exclude='./data/*.db-wal' \
    --exclude='./data/*.db-shm' \
    --exclude='./dvdcoin_bank_windows' \
    --exclude='./conf/deploy.env' \
    --exclude='./conf/.ngrok_token' \
    --exclude='./conf/.jwt_secret' \
    .
  
  ok "Paquete creado: $PACKAGE ($(du -sh "$PACKAGE" | cut -f1))"
  echo "$PACKAGE"
}

# ── Subir archivos ────────────────────────────────────────────────────────────
upload_app() {
  local package="$1"
  step "Subiendo aplicación al servidor"
  
  $SCP_CMD "$package" "$DO_USER@$DO_IP:/tmp/dvdcoin_upload.tar.gz"
  ok "Paquete subido"
  
  # Subir archivos de configuración sensibles por separado
  if [[ -f "$BASE_DIR/conf/jwt_secret.txt" ]]; then
    $SCP_CMD "$BASE_DIR/conf/jwt_secret.txt" "$DO_USER@$DO_IP:/tmp/jwt_secret.txt"
    $SSH_CMD "mkdir -p /home/dvdcoin/app/conf && mv /tmp/jwt_secret.txt /home/dvdcoin/app/conf/ && chown dvdcoin:dvdcoin /home/dvdcoin/app/conf/jwt_secret.txt && chmod 600 /home/dvdcoin/app/conf/jwt_secret.txt"
    ok "JWT secret subido"
  fi
  
  if [[ -f "$BASE_DIR/conf/master.txt" ]]; then
    $SCP_CMD "$BASE_DIR/conf/master.txt" "$DO_USER@$DO_IP:/tmp/master.txt"
    $SSH_CMD "mv /tmp/master.txt /home/dvdcoin/app/conf/ && chown dvdcoin:dvdcoin /home/dvdcoin/app/conf/master.txt && chmod 600 /home/dvdcoin/app/conf/master.txt"
  fi
  
  rm -f "$package"
}

# ── Instalar en servidor ──────────────────────────────────────────────────────
install_app() {
  step "Instalando aplicación en servidor"
  
  ADMINS_REMOTE="${DVDCOIN_ADMINS:-dvd,nebulosa}"
  SUPERADMINS_REMOTE="${DVDCOIN_SUPERADMINS:-dvd,nebulosa}"
  ORIGINS_REMOTE="${ALLOWED_ORIGINS:-https://$APP_DOMAIN}"
  EXPIRE_REMOTE="${JWT_EXPIRE_HOURS:-168}"
  
  $SSH_CMD bash << REMOTE
set -e

# Descomprimir
mkdir -p /home/dvdcoin/app
tar xzf /tmp/dvdcoin_upload.tar.gz -C /home/dvdcoin/app
rm -f /tmp/dvdcoin_upload.tar.gz
chown -R dvdcoin:dvdcoin /home/dvdcoin/app

# Crear entorno virtual
cd /home/dvdcoin/app
if [[ ! -d venv ]]; then
  python3.11 -m venv venv
fi
source venv/bin/activate
pip install --quiet --upgrade pip
pip install --quiet -r requirements.txt

# Crear directorios de datos
mkdir -p /home/dvdcoin/app/data
mkdir -p /home/dvdcoin/app/conf
mkdir -p /home/dvdcoin/app/static/gallery
chown -R dvdcoin:dvdcoin /home/dvdcoin/app/

echo "INSTALL_OK"
REMOTE
  
  ok "Aplicación instalada"
}

# ── Configurar Supervisor ─────────────────────────────────────────────────────
setup_supervisor() {
  step "Configurando Supervisor (arranque automático)"
  
  ADMINS_ESC="${DVDCOIN_ADMINS:-dvd,nebulosa}"
  SUPERADMINS_ESC="${DVDCOIN_SUPERADMINS:-dvd,nebulosa}"
  ORIGINS_ESC="${ALLOWED_ORIGINS:-https://$APP_DOMAIN}"
  
  $SSH_CMD bash << REMOTE
cat > /etc/supervisor/conf.d/dvdcoin.conf << 'SUPERVISOR_EOF'
[program:dvdcoin]
command=/home/dvdcoin/app/venv/bin/python main.py
directory=/home/dvdcoin/app
user=dvdcoin
autostart=true
autorestart=true
startretries=5
stderr_logfile=/var/log/dvdcoin/err.log
stdout_logfile=/var/log/dvdcoin/out.log
stderr_logfile_maxbytes=10MB
stdout_logfile_maxbytes=10MB
environment=HOST="0.0.0.0",PORT="8000",WEB_CONCURRENCY="2",JWT_EXPIRE_HOURS="${JWT_EXPIRE_HOURS:-168}",ALLOWED_ORIGINS="${ORIGINS_ESC}",DVDCOIN_SUPERADMINS="${SUPERADMINS_ESC}",DVDCOIN_ADMINS="${ADMINS_ESC}"
SUPERVISOR_EOF

supervisorctl reread
supervisorctl update
supervisorctl restart dvdcoin 2>/dev/null || supervisorctl start dvdcoin
sleep 2
supervisorctl status dvdcoin
REMOTE
  
  ok "Supervisor configurado"
}

# ── Configurar Caddy (HTTPS) ──────────────────────────────────────────────────
setup_caddy() {
  step "Configurando Caddy (HTTPS automático)"
  
  if [[ -z "$APP_DOMAIN" ]]; then
    info "Sin dominio configurado — Caddy no se configura (acceso por IP en puerto 8000)"
    return
  fi
  
  $SSH_CMD bash << REMOTE
cat > /etc/caddy/Caddyfile << 'CADDY_EOF'
${APP_DOMAIN}, www.${APP_DOMAIN} {
    # HTTPS gestionado automáticamente por Let's Encrypt
    
    # Proxy WebSocket (chat en tiempo real)
    @ws {
        header Connection *Upgrade*
        header Upgrade websocket
    }
    reverse_proxy @ws localhost:8000
    
    # Proxy HTTP principal
    reverse_proxy localhost:8000
    
    # Cabeceras de seguridad
    header {
        Strict-Transport-Security "max-age=31536000; includeSubDomains"
        X-Content-Type-Options nosniff
        X-Frame-Options DENY
        Referrer-Policy "strict-origin-when-cross-origin"
    }
    
    # Logs
    log {
        output file /var/log/dvdcoin/caddy.log {
            roll_size 10MB
            roll_keep 5
        }
    }
}
CADDY_EOF

systemctl reload caddy
systemctl status caddy --no-pager | tail -3
REMOTE
  
  ok "Caddy configurado para $APP_DOMAIN"
}

# ── Configurar Firewall ───────────────────────────────────────────────────────
setup_firewall() {
  step "Configurando firewall (UFW)"
  
  $SSH_CMD bash << 'REMOTE'
ufw --force reset
ufw default deny incoming
ufw default allow outgoing
ufw allow 22/tcp   comment 'SSH'
ufw allow 80/tcp   comment 'HTTP'
ufw allow 443/tcp  comment 'HTTPS'
ufw --force enable
ufw status verbose
REMOTE
  
  ok "Firewall configurado"
}

# ── Migrar bases de datos ─────────────────────────────────────────────────────
migrate_dbs() {
  step "Migrando bases de datos al servidor"
  
  DBS=("users.db" "rights.db" "transactions.db" "stats.db" "opo.db" "messages.db")
  for db in "${DBS[@]}"; do
    local_path="$BASE_DIR/data/$db"
    if [[ -f "$local_path" ]]; then
      $SCP_CMD "$local_path" "$DO_USER@$DO_IP:/tmp/$db"
      $SSH_CMD "mv /tmp/$db /home/dvdcoin/app/data/$db && chown dvdcoin:dvdcoin /home/dvdcoin/app/data/$db"
      ok "Migrado: $db"
    else
      info "No encontrado localmente: $db (se creará vacío)"
    fi
  done
}

# ── Backup automático ─────────────────────────────────────────────────────────
setup_backup() {
  step "Configurando backup automático"
  
  $SSH_CMD bash << 'REMOTE'
cat > /home/dvdcoin/backup.sh << 'BACKUP_EOF'
#!/bin/bash
DATE=$(date +%Y%m%d_%H%M)
DEST=/home/dvdcoin/backups
mkdir -p "$DEST"
for db in users rights transactions stats opo messages; do
    src="/home/dvdcoin/app/data/${db}.db"
    [[ -f "$src" ]] && python3 -c "
import sqlite3, shutil, sys
src, dst = sys.argv[1], sys.argv[2]
conn = sqlite3.connect(src)
backup = sqlite3.connect(dst)
conn.backup(backup)
backup.close()
conn.close()
print(f'Backup OK: {dst}')
" "$src" "${DEST}/${db}_${DATE}.db"
done
# Mantener 14 días
find "$DEST" -name "*.db" -mtime +14 -delete
BACKUP_EOF

chmod +x /home/dvdcoin/backup.sh
chown dvdcoin:dvdcoin /home/dvdcoin/backup.sh

# Cron diario a las 3:00
(crontab -u dvdcoin -l 2>/dev/null; echo "0 3 * * * /home/dvdcoin/backup.sh >> /var/log/dvdcoin/backup.log 2>&1") | \
  crontab -u dvdcoin -
echo "Backup cron configurado"
REMOTE
  
  ok "Backup automático configurado (diario 3:00 AM)"
}

# ── Resumen final ─────────────────────────────────────────────────────────────
print_summary() {
  echo -e "\n${GOLD}${BOLD}╔══════════════════════════════════════════════════════════════╗"
  echo    "║              DESPLIEGUE COMPLETADO ✓                         ║"
  echo -e "╚══════════════════════════════════════════════════════════════╝${RESET}\n"
  
  if [[ -n "$APP_DOMAIN" ]]; then
    echo -e "  🌐 App disponible en: ${CYAN}https://$APP_DOMAIN${RESET}"
  else
    echo -e "  🌐 App disponible en: ${CYAN}http://$DO_IP:8000${RESET}"
  fi
  
  echo -e "  🖥  Servidor:         ${CYAN}$DO_USER@$DO_IP${RESET}"
  echo -e "\n  ${DIM}Comandos útiles:${RESET}"
  echo -e "  ${DIM}Ver logs:    bash scripts/view_logs.sh${RESET}"
  echo -e "  ${DIM}Reiniciar:   bash scripts/remote_restart.sh${RESET}"
  echo -e "  ${DIM}SSH directo: ssh -i $DO_KEY $DO_USER@$DO_IP${RESET}\n"
}

# ─── MAIN ─────────────────────────────────────────────────────────────────────
banner
load_config
check_ssh

# Detectar si es primera instalación
if ! $SSH_CMD "test -f /home/dvdcoin/app/main.py" 2>/dev/null; then
  echo -e "\n${CYAN}Primera instalación detectada.${RESET}"
  setup_server
fi

PACKAGE=$(package_app)
upload_app "$PACKAGE"
install_app
migrate_dbs
setup_supervisor
setup_caddy
setup_firewall
setup_backup
print_summary
