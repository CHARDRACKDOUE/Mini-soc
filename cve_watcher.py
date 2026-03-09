import urllib.request
import urllib.error
import json
import sqlite3
import os
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "soc.db")

# ─── BASE DE DONNÉES ───
def init_cve_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS cves (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            cve_id      TEXT UNIQUE,
            description TEXT,
            score       REAL,
            severity    TEXT,
            published   TEXT,
            fetched_at  TEXT
        )
    """)
    conn.commit()
    conn.close()


def save_cve(cve_id: str, description: str, score: float, severity: str, published: str):
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        INSERT INTO cves (cve_id, description, score, severity, published, fetched_at)
        VALUES (?,?,?,?,?,?)
        ON CONFLICT(cve_id) DO UPDATE SET
            score=excluded.score,
            severity=excluded.severity,
            fetched_at=excluded.fetched_at
    """, (cve_id, description, score, severity, published, datetime.utcnow().isoformat()))
    conn.commit()
    conn.close()


def get_cves(limit: int = 10):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT * FROM cves ORDER BY score DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ─── RÉCUPÉRATION CVE ───
def fetch_cves_nvd(keyword: str = "linux", limit: int = 10) -> list:
    """
    Interroge l'API NVD (NIST) pour récupérer les dernières CVE.
    API gratuite, sans clé requise.
    """
    url = (
        f"https://services.nvd.nist.gov/rest/json/cves/2.0"
        f"?keywordSearch={keyword}&resultsPerPage={limit}"
    )
    print(f"[*] Récupération CVE depuis NVD : {keyword}")
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "MiniSOC/1.0"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())
        cves = []
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            cve_id = cve.get("id", "N/A")
            desc = next(
                (d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"),
                "Aucune description"
            )[:120]
            metrics = cve.get("metrics", {})
            score = 0.0
            severity = "INCONNU"
            for key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
                if key in metrics and metrics[key]:
                    m = metrics[key][0].get("cvssData", {})
                    score = m.get("baseScore", 0.0)
                    severity = m.get("baseSeverity", "INCONNU")
                    break
            published = cve.get("published", "")[:10]
            cves.append({
                "cve_id": cve_id,
                "description": desc,
                "score": score,
                "severity": severity,
                "published": published
            })
        print(f"[+] {len(cves)} CVE récupérées")
        return cves
    except Exception as e:
        print(f"[!] API NVD inaccessible : {e} — utilisation des données simulées")
        return _simulate_cves()


def _simulate_cves() -> list:
    """CVE simulées pour la démo offline."""
    return [
        {"cve_id": "CVE-2026-1234", "description": "RCE critique dans OpenSSH 9.x permettant l'exécution de code à distance", "score": 9.8, "severity": "CRITICAL", "published": "2026-03-01"},
        {"cve_id": "CVE-2026-0891", "description": "Élévation de privilèges dans le noyau Linux via une race condition", "score": 7.2, "severity": "HIGH", "published": "2026-02-28"},
        {"cve_id": "CVE-2025-9987", "description": "XSS persistant dans Apache HTTP Server 2.4.x via les en-têtes HTTP", "score": 6.5, "severity": "MEDIUM", "published": "2026-02-25"},
        {"cve_id": "CVE-2025-8821", "description": "Fuite mémoire dans nginx < 1.25.3 lors du traitement de requêtes malformées", "score": 4.3, "severity": "MEDIUM", "published": "2026-02-20"},
        {"cve_id": "CVE-2025-7744", "description": "SQLite : injection via les noms de colonnes dans certaines requêtes préparées", "score": 5.9, "severity": "MEDIUM", "published": "2026-02-18"},
    ]


# ─── CYCLE COMPLET ───
def run_cve_watch(keyword: str = "linux"):
    print("\n" + "="*50)
    print(f"  MINI SOC — Veille CVE {datetime.utcnow().strftime('%H:%M:%S')}")
    print("="*50)

    init_cve_db()
    cves = fetch_cves_nvd(keyword)
    for c in cves:
        save_cve(c["cve_id"], c["description"], c["score"], c["severity"], c["published"])
        icon = "🔴" if c["score"] >= 9 else "🟠" if c["score"] >= 7 else "🟡"
        print(f"  {icon} {c['cve_id']:20s} score={c['score']} — {c['description'][:60]}...")

    print(f"\n[✓] {len(cves)} CVE enregistrées\n")
    return cves


if __name__ == "__main__":
    run_cve_watch()
