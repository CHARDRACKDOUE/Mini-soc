import os
import shutil
import sqlite3
import tarfile
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH  = os.path.join(BASE_DIR, "soc.db")
BACKUP_DIR = os.path.join(BASE_DIR, "backups")


# ─── BASE DE DONNÉES ───
def init_backup_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS backups (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            filename   TEXT,
            size_kb    REAL,
            timestamp  TEXT,
            status     TEXT
        )
    """)
    conn.commit()
    conn.close()


def save_backup_record(filename: str, size_kb: float, status: str = "OK"):
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "INSERT INTO backups (filename, size_kb, timestamp, status) VALUES (?,?,?,?)",
        (filename, size_kb, datetime.utcnow().isoformat(), status)
    )
    conn.commit()
    conn.close()


def get_backups(limit: int = 10):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT * FROM backups ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ─── SAUVEGARDE ───
def run_backup():
    """
    Crée une archive .tar.gz de la base de données SOC.
    Conserve les 7 dernières sauvegardes.
    """
    print("\n" + "="*50)
    print(f"  MINI SOC — Sauvegarde {datetime.utcnow().strftime('%H:%M:%S')}")
    print("="*50)

    init_backup_db()
    os.makedirs(BACKUP_DIR, exist_ok=True)

    timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename  = f"soc_backup_{timestamp}.tar.gz"
    filepath  = os.path.join(BACKUP_DIR, filename)

    try:
        # Crée l'archive
        with tarfile.open(filepath, "w:gz") as tar:
            if os.path.exists(DB_PATH):
                tar.add(DB_PATH, arcname="soc.db")
            # Ajoute les logs si présents
            logs_dir = os.path.join(BASE_DIR, "logs")
            if os.path.exists(logs_dir):
                tar.add(logs_dir, arcname="logs")

        size_kb = round(os.path.getsize(filepath) / 1024, 2)
        save_backup_record(filename, size_kb, "OK")
        print(f"[✓] Sauvegarde créée : {filename} ({size_kb} KB)")

        # Nettoyage : garde seulement les 7 dernières
        _cleanup_old_backups()
        return {"status": "OK", "filename": filename, "size_kb": size_kb}

    except Exception as e:
        save_backup_record(filename, 0, f"ERREUR: {str(e)}")
        print(f"[!] Erreur sauvegarde : {e}")
        return {"status": "ERREUR", "error": str(e)}


def _cleanup_old_backups(keep: int = 7):
    """Supprime les anciennes sauvegardes au-delà de `keep`."""
    files = sorted([
        f for f in os.listdir(BACKUP_DIR) if f.endswith(".tar.gz")
    ])
    to_delete = files[:-keep] if len(files) > keep else []
    for f in to_delete:
        os.remove(os.path.join(BACKUP_DIR, f))
        print(f"[~] Ancienne sauvegarde supprimée : {f}")


if __name__ == "__main__":
    run_backup()
