#!/usr/bin/env python3
# scripts/inspect_db.py — Inspecciona las bases de datos locales

import sqlite3, os
from pathlib import Path

BASE_DIR = Path(__file__).parent.parent
DATA_DIR = BASE_DIR / "data"

GOLD  = "\033[93m"
GREEN = "\033[92m"
CYAN  = "\033[96m"
DIM   = "\033[2m"
RESET = "\033[0m"
BOLD  = "\033[1m"

DBS = {
    "users.db":        ["users", "lang_prefs"],
    "rights.db":       ["user_roles", "permissions"],
    "transactions.db": ["transactions"],
    "stats.db":        ["stats", "sessions"],
    "opo.db":          ["opo_games", "opo_history"],
    "messages.db":     ["messages", "channels"],
}

print(f"\n{GOLD}{BOLD}DVDcoin Bank — Inspección de bases de datos{RESET}")
print(f"{DIM}Directorio: {DATA_DIR}{RESET}\n")

for db_name in DBS:
    db_path = DATA_DIR / db_name
    if not db_path.exists():
        print(f"  {DIM}⚠  {db_name} — no existe{RESET}")
        continue
    
    size = db_path.stat().st_size
    print(f"{CYAN}{BOLD}{db_name}{RESET} ({size/1024:.1f} KB)")
    
    try:
        conn = sqlite3.connect(str(db_path))
        cursor = conn.cursor()
        
        tables = cursor.execute(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
        ).fetchall()
        
        for (table,) in tables:
            try:
                count = cursor.execute(f"SELECT COUNT(*) FROM [{table}]").fetchone()[0]
                cols = cursor.execute(f"PRAGMA table_info([{table}])").fetchall()
                col_names = [c[1] for c in cols]
                print(f"  {GREEN}├─{RESET} {table:<30} {DIM}{count:>6} filas  [{', '.join(col_names[:4])}{'...' if len(col_names) > 4 else ''}]{RESET}")
            except Exception as e:
                print(f"  {GREEN}├─{RESET} {table:<30} {DIM}error: {e}{RESET}")
        
        conn.close()
    except Exception as e:
        print(f"  ✗ Error abriendo {db_name}: {e}")
    
    print()

print(f"{DIM}Usa SQLTools en VS Code para explorar visualmente las tablas.{RESET}\n")
