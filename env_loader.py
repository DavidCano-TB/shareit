#!/usr/bin/env python3
# =============================================================================
# env_loader.py — Añadir este import AL INICIO de main.py (línea 1)
#
# Carga automáticamente conf/deploy.env y .env.local si existen.
# Permite cambiar todos los parámetros sin tocar el código.
#
# INSTRUCCIONES:
#   Añade esta línea al principio de main.py, justo después de los imports:
#
#       from env_loader import load_env
#       load_env()
#
# =============================================================================

import os
from pathlib import Path


def load_env():
    """
    Carga variables de entorno desde:
    1. conf/deploy.env   (configuración de producción)
    2. .env.local        (generado por setup_wizard.py)
    3. .env              (fallback estándar)
    
    Las variables ya definidas en el entorno tienen prioridad (no se sobreescriben).
    Así, las variables del sistema/hosting siempre ganan.
    """
    base = Path(__file__).parent
    
    env_files = [
        base / "conf" / "deploy.env",
        base / ".env.local",
        base / ".env",
    ]
    
    loaded = []
    for env_path in env_files:
        if env_path.exists():
            _load_file(env_path)
            loaded.append(str(env_path.name))
    
    if loaded:
        import logging
        logging.getLogger("dvdcoin").info(f"Env loaded from: {', '.join(loaded)}")
    
    # Primera ejecución: lanzar setup wizard si no hay configuración
    _check_first_run(base)


def _load_file(path: Path):
    """Parse key=value lines, respetando variables ya existentes."""
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        # Solo setear si no existe ya en el entorno
        if key and key not in os.environ:
            os.environ[key] = value


def _check_first_run(base: Path):
    """
    Si es la primera ejecución (sin conf/deploy.env ni jwt_secret.txt),
    muestra un aviso para ejecutar el wizard.
    """
    conf_dir = base / "conf"
    jwt_file = conf_dir / "jwt_secret.txt"
    deploy_env = conf_dir / "deploy.env"
    
    if not jwt_file.exists() and not deploy_env.exists():
        print("""
╔══════════════════════════════════════════════════════════════╗
║  DVDcoin Bank — PRIMERA EJECUCIÓN DETECTADA                  ║
║                                                              ║
║  Ejecuta el wizard de configuración:                         ║
║      python setup_wizard.py                                  ║
║                                                              ║
║  O en VS Code: Ctrl+Shift+P → Run Task →                     ║
║      "🧙 Setup Wizard (Primera configuración)"               ║
╚══════════════════════════════════════════════════════════════╝
""")


if __name__ == "__main__":
    # Test rápido
    load_env()
    print("HOST:", os.getenv("HOST", "no definido"))
    print("PORT:", os.getenv("PORT", "no definido"))
    print("DOMAIN:", os.getenv("DOMAIN", "no definido"))
