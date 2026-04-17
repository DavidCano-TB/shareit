#!/usr/bin/env python3
# =============================================================================
# DVDcoin Bank — Setup Wizard de Primera Ejecución
# Ejecutar con:  python setup_wizard.py
# Guarda la configuración en conf/deploy.env y conf/jwt_secret.txt
# =============================================================================

import os, sys, secrets, string, sqlite3, shutil, json
from pathlib import Path

BASE_DIR = Path(__file__).parent
CONF_DIR = BASE_DIR / "conf"
DATA_DIR = BASE_DIR / "data"
ENV_FILE = CONF_DIR / "deploy.env"
JWT_FILE = CONF_DIR / "jwt_secret.txt"

GOLD  = "\033[93m"
GREEN = "\033[92m"
CYAN  = "\033[96m"
RED   = "\033[91m"
BOLD  = "\033[1m"
RESET = "\033[0m"
DIM   = "\033[2m"

def banner():
    print(f"""
{GOLD}{BOLD}
╔══════════════════════════════════════════════════════════════╗
║          DVDcoin Bank — SETUP WIZARD v1.0                    ║
║          Primera configuración del servidor                   ║
╚══════════════════════════════════════════════════════════════╝
{RESET}
Este asistente configura todos los parámetros de despliegue.
Los datos se guardan en {CYAN}conf/deploy.env{RESET} (NO subas este archivo a Git).
""")

def ask(prompt: str, default: str = "", secret: bool = False, required: bool = True) -> str:
    default_hint = f" [{DIM}{default}{RESET}]" if default else ""
    while True:
        if secret:
            import getpass
            val = getpass.getpass(f"  {CYAN}{prompt}{default_hint}: {RESET}")
        else:
            val = input(f"  {CYAN}{prompt}{default_hint}: {RESET}").strip()
        if not val:
            if default:
                return default
            if not required:
                return ""
            print(f"  {RED}⚠  Campo requerido. Inténtalo de nuevo.{RESET}")
        else:
            return val

def ask_choice(prompt: str, choices: list, default: int = 0) -> str:
    print(f"\n  {CYAN}{prompt}{RESET}")
    for i, c in enumerate(choices):
        marker = f"{GREEN}▶{RESET}" if i == default else " "
        print(f"  {marker} [{i+1}] {c}")
    while True:
        raw = input(f"  Elige [1-{len(choices)}] (default={default+1}): ").strip()
        if not raw:
            return choices[default]
        if raw.isdigit() and 1 <= int(raw) <= len(choices):
            return choices[int(raw)-1]
        print(f"  {RED}Opción inválida.{RESET}")

def generate_secret(n=32) -> str:
    return secrets.token_hex(n)

def generate_master_pwd(n=12) -> str:
    chars = string.ascii_letters + string.digits
    return "dvd_" + "".join(secrets.choice(chars) for _ in range(n))

def load_existing() -> dict:
    config = {}
    if ENV_FILE.exists():
        for line in ENV_FILE.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, _, v = line.partition("=")
                config[k.strip()] = v.strip().strip('"')
    return config

def save_env(config: dict):
    CONF_DIR.mkdir(parents=True, exist_ok=True)
    lines = [
        "# DVDcoin Bank — Configuración de despliegue",
        "# Generado por setup_wizard.py — NO subir a Git",
        "# Editar manualmente o volver a ejecutar: python setup_wizard.py",
        "",
    ]
    for k, v in config.items():
        lines.append(f'{k}="{v}"')
    ENV_FILE.write_text("\n".join(lines) + "\n")
    ENV_FILE.chmod(0o600)

def save_jwt_secret(secret: str):
    CONF_DIR.mkdir(parents=True, exist_ok=True)
    JWT_FILE.write_text(secret)
    JWT_FILE.chmod(0o600)

def save_master_pwd(pwd: str):
    p = CONF_DIR / "master.txt"
    if not p.exists():
        p.write_text(pwd)
        p.chmod(0o600)

def update_main_py(config: dict):
    """Crea un archivo .env.local que main.py lee automáticamente al arrancar."""
    env_local = BASE_DIR / ".env.local"
    lines = []
    mapping = {
        "HOST":               config.get("HOST", "0.0.0.0"),
        "PORT":               config.get("PORT", "8000"),
        "WEB_CONCURRENCY":    config.get("WEB_CONCURRENCY", "1"),
        "JWT_EXPIRE_HOURS":   config.get("JWT_EXPIRE_HOURS", "168"),
        "ALLOWED_ORIGINS":    config.get("ALLOWED_ORIGINS", "http://localhost:8000"),
        "DVDCOIN_ADMINS":     config.get("DVDCOIN_ADMINS", "admin"),
        "DVDCOIN_SUPERADMINS":config.get("DVDCOIN_SUPERADMINS", "dvd"),
        "DVDCOIN_BASE_DIR":   str(BASE_DIR),
        "DVDCOIN_DATA_DIR":   str(DATA_DIR),
    }
    for k, v in mapping.items():
        lines.append(f"{k}={v}")
    env_local.write_text("\n".join(lines) + "\n")

def check_python():
    if sys.version_info < (3, 9):
        print(f"{RED}✗ Necesitas Python 3.9+. Versión actual: {sys.version}{RESET}")
        sys.exit(1)
    print(f"  {GREEN}✓ Python {sys.version.split()[0]}{RESET}")

def check_deps():
    required = ["fastapi", "uvicorn", "jose", "bcrypt", "pydantic"]
    missing = []
    for dep in required:
        try:
            __import__(dep.replace("-", "_"))
        except ImportError:
            missing.append(dep)
    if missing:
        print(f"  {RED}✗ Faltan dependencias: {', '.join(missing)}{RESET}")
        print(f"  {DIM}Instala con: pip install -r requirements.txt{RESET}")
        return False
    print(f"  {GREEN}✓ Dependencias OK{RESET}")
    return True

def check_dbs():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    dbs = ["users.db", "rights.db", "transactions.db", "stats.db", "opo.db", "messages.db"]
    for db in dbs:
        path = DATA_DIR / db
        if path.exists():
            print(f"  {GREEN}✓ {db}{RESET}")
        else:
            print(f"  {DIM}  {db} — se creará al arrancar{RESET}")

def migrate_dbs(source_dir: str):
    src = Path(source_dir)
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    dbs = ["users.db", "rights.db", "transactions.db", "stats.db", "opo.db", "messages.db"]
    for db in dbs:
        src_path = src / db
        dst_path = DATA_DIR / db
        if src_path.exists():
            shutil.copy2(src_path, dst_path)
            try:
                conn = sqlite3.connect(str(dst_path))
                count = conn.execute("SELECT count(*) FROM sqlite_master").fetchone()[0]
                conn.close()
                print(f"  {GREEN}✓ Migrado {db} ({count} tablas){RESET}")
            except Exception as e:
                print(f"  {RED}✗ Error verificando {db}: {e}{RESET}")
        else:
            print(f"  {DIM}  {db} — no encontrado en origen{RESET}")

# ─── SECCIONES DEL WIZARD ────────────────────────────────────────────────────

def section_server(existing: dict) -> dict:
    print(f"\n{GOLD}{BOLD}━━━ 1. CONFIGURACIÓN DEL SERVIDOR ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{RESET}")
    env = ask_choice(
        "¿Dónde vas a ejecutar la app?",
        ["Local (desarrollo)", "DigitalOcean Droplet", "Hetzner VPS", "Otro VPS/servidor"],
        default=0
    )
    
    if "Local" in env:
        host = "127.0.0.1"
        port = ask("Puerto", existing.get("PORT", "8000"))
        workers = "1"
        domain = "localhost"
    else:
        host = "0.0.0.0"
        port = ask("Puerto interno (normalmente 8000)", existing.get("PORT", "8000"))
        workers = ask("Número de workers uvicorn", existing.get("WEB_CONCURRENCY", "2"))
        domain = ask("Dominio principal (ej: dvd.ch o tu-ip.nip.io)", existing.get("DOMAIN", ""))
    
    return {
        "HOST": host,
        "PORT": port,
        "WEB_CONCURRENCY": workers,
        "DOMAIN": domain,
        "ENV_MODE": "production" if "Local" not in env else "development",
    }

def section_cors(existing: dict, domain: str) -> dict:
    print(f"\n{GOLD}{BOLD}━━━ 2. CORS / DOMINIOS PERMITIDOS ━━━━━━━━━━━━━━━━━━━━━━━━━━━━{RESET}")
    if domain and domain != "localhost":
        suggested = f"https://{domain},https://www.{domain}"
    else:
        suggested = "http://localhost:8000,http://127.0.0.1:8000"
    origins = ask(
        "Orígenes CORS permitidos (separados por coma)",
        existing.get("ALLOWED_ORIGINS", suggested)
    )
    return {"ALLOWED_ORIGINS": origins}

def section_admins(existing: dict) -> dict:
    print(f"\n{GOLD}{BOLD}━━━ 3. ADMINISTRADORES ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{RESET}")
    print(f"  {DIM}Superadmins: acceso total. Admins: panel de administración.{RESET}")
    superadmins = ask(
        "Superadmins (separados por coma)",
        existing.get("DVDCOIN_SUPERADMINS", "dvd,nebulosa")
    )
    admins = ask(
        "Admins (separados por coma)",
        existing.get("DVDCOIN_ADMINS", "dvd,nebulosa,nina,victor,yu,roy,aitor")
    )
    return {
        "DVDCOIN_SUPERADMINS": superadmins,
        "DVDCOIN_ADMINS": admins,
    }

def section_security(existing: dict) -> dict:
    print(f"\n{GOLD}{BOLD}━━━ 4. SEGURIDAD / JWT ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{RESET}")
    expire = ask(
        "Duración de sesión JWT (horas)",
        existing.get("JWT_EXPIRE_HOURS", "168")
    )
    
    # JWT secret
    existing_jwt = JWT_FILE.read_text().strip() if JWT_FILE.exists() else ""
    if existing_jwt:
        change = ask_choice("JWT secret ya existe, ¿qué hacer?",
                            ["Mantener el actual", "Generar uno nuevo (invalida sesiones)"],
                            default=0)
        if "Mantener" in change:
            jwt_secret = existing_jwt
            print(f"  {GREEN}✓ JWT secret conservado{RESET}")
        else:
            jwt_secret = generate_secret()
            print(f"  {GREEN}✓ Nuevo JWT secret generado{RESET}")
    else:
        jwt_secret = generate_secret()
        print(f"  {GREEN}✓ JWT secret generado{RESET}")
    
    return {
        "JWT_EXPIRE_HOURS": expire,
        "_jwt_secret": jwt_secret,
    }

def section_digitalocean(existing: dict) -> dict:
    print(f"\n{GOLD}{BOLD}━━━ 5. DIGITALOCEAN (opcional) ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{RESET}")
    use_do = ask_choice("¿Configuras acceso a DigitalOcean?",
                        ["Sí, ahora", "No, saltar"],
                        default=1)
    if "No" in use_do:
        return {}
    
    print(f"""
  {DIM}Plan recomendado para DVDcoin (sin vídeo): Basic Droplet $6/mes (1vCPU, 1GB RAM)
  Plan para vídeo en directo:                   Basic Droplet $12/mes (2vCPU, 2GB RAM)
  Para múltiples streams simultáneos:            CPU-Optimized $48/mes (2vCPU, 4GB RAM)
  
  Crea tu Droplet en: https://cloud.digitalocean.com/droplets/new
  Sistema operativo recomendado: Ubuntu 24.04 LTS{RESET}
""")
    
    do_ip = ask("IP del Droplet DigitalOcean", existing.get("DO_DROPLET_IP", ""), required=False)
    do_user = ask("Usuario SSH", existing.get("DO_SSH_USER", "root"), required=False)
    do_key = ask("Ruta a tu clave SSH privada", existing.get("DO_SSH_KEY", "~/.ssh/id_rsa"), required=False)
    
    return {
        "DO_DROPLET_IP": do_ip,
        "DO_SSH_USER": do_user,
        "DO_SSH_KEY": do_key,
    }

def section_database(existing: dict) -> dict:
    print(f"\n{GOLD}{BOLD}━━━ 6. BASE DE DATOS ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{RESET}")
    print(f"  {DIM}La app usa SQLite (5 archivos .db). Para producción con vídeo")
    print(f"  se recomienda migrar a PostgreSQL en el futuro.{RESET}")
    
    db_action = ask_choice(
        "¿Qué hacer con las bases de datos?",
        [
            "Usar las existentes en ./data/",
            "Migrar desde otra carpeta",
            "Crear nuevas (bases de datos vacías)",
        ],
        default=0
    )
    
    if "otra carpeta" in db_action:
        src = ask("Ruta a la carpeta con los .db existentes", str(BASE_DIR / "data"))
        if os.path.isdir(src):
            print(f"\n  Migrando bases de datos desde: {src}")
            migrate_dbs(src)
        else:
            print(f"  {RED}✗ Carpeta no encontrada: {src}{RESET}")
    elif "vacías" in db_action:
        print(f"  {GREEN}✓ Se crearán automáticamente al arrancar main.py{RESET}")
    else:
        print(f"  {GREEN}✓ Usando ./data/ existente{RESET}")
        check_dbs()
    
    return {"DVDCOIN_DATA_DIR": str(DATA_DIR)}

def section_ngrok(existing: dict) -> dict:
    print(f"\n{GOLD}{BOLD}━━━ 7. NGROK (túnel local → internet, opcional) ━━━━━━━━━━━━━━━{RESET}")
    print(f"  {DIM}Ngrok es útil para desarrollo local con URL pública temporal.{RESET}")
    use = ask_choice("¿Usar ngrok?", ["Sí", "No"], default=1)
    if "No" in use:
        return {}
    token = ask("Ngrok authtoken (de https://dashboard.ngrok.com/get-started/your-authtoken)",
                existing.get("NGROK_TOKEN", ""), required=False)
    return {"NGROK_TOKEN": token}

# ─── RESUMEN Y GUARDADO ───────────────────────────────────────────────────────

def save_and_summary(config: dict):
    jwt_secret = config.pop("_jwt_secret", None)
    
    save_env(config)
    if jwt_secret:
        save_jwt_secret(jwt_secret)
    
    master = generate_master_pwd()
    save_master_pwd(master)
    
    update_main_py(config)
    
    print(f"""
{GOLD}{BOLD}━━━ CONFIGURACIÓN GUARDADA ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{RESET}

  {GREEN}✓{RESET} conf/deploy.env       → variables de entorno
  {GREEN}✓{RESET} conf/jwt_secret.txt   → secreto JWT (privado)
  {GREEN}✓{RESET} conf/master.txt       → contraseña maestra emergencia
  {GREEN}✓{RESET} .env.local            → cargado automáticamente por main.py

{GOLD}PRÓXIMOS PASOS:{RESET}

  1. Instalar dependencias (si no lo has hecho):
     {CYAN}pip install -r requirements.txt{RESET}

  2. Arrancar en desarrollo:
     {CYAN}python main.py{RESET}
     o en VS Code: presiona {CYAN}F5{RESET}

  3. Para desplegar en DigitalOcean:
     {CYAN}bash scripts/deploy_digitalocean.sh{RESET}

  4. App disponible en:
     {CYAN}http://localhost:{config.get('PORT','8000')}{RESET}
""")
    
    if config.get("DO_DROPLET_IP"):
        print(f"  DigitalOcean IP guardada: {CYAN}{config['DO_DROPLET_IP']}{RESET}")
        print(f"  Despliega con: {CYAN}bash scripts/deploy_digitalocean.sh{RESET}\n")

# ─── MAIN ─────────────────────────────────────────────────────────────────────

def main():
    banner()
    
    # Detectar si ya existe configuración
    existing = load_existing()
    if existing:
        print(f"  {GREEN}⚡ Configuración existente detectada en conf/deploy.env{RESET}")
        action = ask_choice(
            "¿Qué quieres hacer?",
            ["Modificar configuración existente", "Empezar desde cero", "Solo verificar estado"],
            default=0
        )
        if "verificar" in action.lower():
            print(f"\n{GOLD}{BOLD}Estado actual:{RESET}")
            check_python()
            check_deps()
            print(f"\n  Bases de datos:")
            check_dbs()
            print(f"\n  Configuración:")
            for k, v in existing.items():
                if "secret" not in k.lower() and "token" not in k.lower():
                    print(f"  {DIM}{k:<28}{RESET} = {CYAN}{v}{RESET}")
            return
        if "cero" in action.lower():
            existing = {}
    
    print(f"\n{DIM}Completa cada sección (Enter para aceptar el valor por defecto){RESET}")
    
    config = {}
    
    # Sección 1: Servidor
    srv = section_server(existing)
    config.update(srv)
    
    # Sección 2: CORS
    config.update(section_cors(existing, config.get("DOMAIN", "")))
    
    # Sección 3: Admins
    config.update(section_admins(existing))
    
    # Sección 4: Seguridad
    config.update(section_security(existing))
    
    # Sección 5: DigitalOcean
    config.update(section_digitalocean(existing))
    
    # Sección 6: Base de datos
    config.update(section_database(existing))
    
    # Sección 7: Ngrok (opcional)
    config.update(section_ngrok(existing))
    
    # Guardar todo
    save_and_summary(config)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n\n{RED}Cancelado por el usuario.{RESET}\n")
        sys.exit(0)
