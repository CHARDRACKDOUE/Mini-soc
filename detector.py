import subprocess
import sqlite3
import os
import json
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "soc.db")


# ─── BASE DE DONNÉES ───
def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            ip        TEXT,
            message   TEXT,
            level     TEXT
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS hosts (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            ip        TEXT UNIQUE,
            hostname  TEXT,
            status    TEXT,
            last_seen TEXT
        )
    """)
    conn.commit()
    conn.close()


def save_alert(ip: str, message: str, level: str = "INFO"):
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "INSERT INTO alerts (timestamp, ip, message, level) VALUES (?,?,?,?)",
        (datetime.utcnow().isoformat(), ip, message, level)
    )
    conn.commit()
    conn.close()


def save_host(ip: str, hostname: str = "Inconnu", status: str = "OK"):
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        INSERT INTO hosts (ip, hostname, status, last_seen)
        VALUES (?,?,?,?)
        ON CONFLICT(ip) DO UPDATE SET
            hostname=excluded.hostname,
            status=excluded.status,
            last_seen=excluded.last_seen
    """, (ip, hostname, status, datetime.utcnow().isoformat()))
    conn.commit()
    conn.close()


def get_alerts(limit: int = 20):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_hosts():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT * FROM hosts ORDER BY id ASC"
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ─── SCAN RÉSEAU ───
def scan_network(target: str = "192.168.31.0/24") -> list:
    """
    Lance un scan nmap ping (-sn) pour découvrir les hôtes actifs.
    Retourne la liste des IPs trouvées.
    """
    print(f"[*] Scan réseau : {target}")
    try:
        result = subprocess.run(
            ["nmap", "-sn", "--open", target],
            capture_output=True, text=True, timeout=60
        )
        ips = []
        for line in result.stdout.splitlines():
            if "Nmap scan report for" in line:
                parts = line.split()
                ip = parts[-1].strip("()")
                ips.append(ip)
        print(f"[+] {len(ips)} hôtes trouvés : {ips}")
        return ips
    except FileNotFoundError:
        print("[!] nmap non installé — simulation activée")
        return _simulate_hosts()
    except Exception as e:
        print(f"[!] Erreur scan : {e}")
        return _simulate_hosts()


def _simulate_hosts() -> list:
    """Hôtes simulés si nmap non disponible."""
    return [
        "192.168.31.1",
        "192.168.31.3",
        "192.168.31.7",
        "192.168.31.45",
        "192.168.31.99",
    ]


# ─── SCAN DE PORTS ───
def scan_ports(ip: str, ports: str = "22,80,443,3306,8080,8443") -> dict:
    """
    Scanne les ports courants d'une IP.
    Retourne un dict {port: état}.
    """
    print(f"[*] Scan ports {ip} ...")
    try:
        result = subprocess.run(
            ["nmap", "-p", ports, "--open", ip],
            capture_output=True, text=True, timeout=30
        )
        open_ports = []
        for line in result.stdout.splitlines():
            if "/tcp" in line and "open" in line:
                port = line.split("/")[0].strip()
                open_ports.append(int(port))
        return {"ip": ip, "open_ports": open_ports}
    except FileNotFoundError:
        return _simulate_ports(ip)
    except Exception as e:
        print(f"[!] Erreur ports {ip} : {e}")
        return {"ip": ip, "open_ports": []}


def _simulate_ports(ip: str) -> dict:
    """Ports simulés pour la démo."""
    mapping = {
        "192.168.31.1":  [80, 443],
        "192.168.31.3":  [22, 80, 443, 5000],
        "192.168.31.7":  [22, 8443],
        "192.168.31.45": [22, 80, 443, 3306, 8080],
        "192.168.31.99": [22],
    }
    return {"ip": ip, "open_ports": mapping.get(ip, [])}


# ─── DÉTECTION D'INTRUSION ───
KNOWN_HOSTS = {"192.168.31.1", "192.168.31.3"}
SUSPICIOUS_PORTS = {3306, 8080, 8443, 4444, 1337, 6667}
MAX_PORTS_THRESHOLD = 4  # trop de ports ouverts = suspect


def analyse_host(ip: str, open_ports: list) -> str:
    """
    Analyse un hôte et retourne son niveau de menace.
    Génère des alertes dans la BDD.
    """
    level = "OK"

    # Hôte inconnu
    if ip not in KNOWN_HOSTS:
        save_alert(ip, f"Nouvel hôte inconnu détecté : {ip}", "INFO")
        level = "SUSPECT"

    # Trop de ports ouverts = scan possible
    if len(open_ports) >= MAX_PORTS_THRESHOLD:
        save_alert(ip, f"Scan de ports suspect : {open_ports}", "CRITIQUE")
        save_host(ip, "Inconnu", "BLOQUÉ")
        return "BLOQUÉ"

    # Ports dangereux ouverts
    danger_ports = [p for p in open_ports if p in SUSPICIOUS_PORTS]
    if danger_ports:
        save_alert(ip, f"Ports suspects ouverts : {danger_ports}", "MOYEN")
        level = "SUSPECT"

    save_host(ip, "Inconnu" if ip not in KNOWN_HOSTS else ip, level)
    return level


# ─── CYCLE COMPLET ───
def run_detection(target: str = "192.168.31.0/24"):
    """
    Lance un cycle complet : découverte + analyse de chaque hôte.
    """
    print("\n" + "="*50)
    print(f"  MINI SOC — Cycle détection {datetime.utcnow().strftime('%H:%M:%S')}")
    print("="*50)

    init_db()
    hosts = scan_network(target)
    results = []

    for ip in hosts:
        port_data = scan_ports(ip)
        open_ports = port_data["open_ports"]
        status = analyse_host(ip, open_ports)
        results.append({
            "ip": ip,
            "open_ports": open_ports,
            "status": status
        })
        print(f"  {ip:20s} ports={open_ports} → {status}")

    print(f"\n[✓] {len(hosts)} hôtes analysés\n")
    return results


# ─── POINT D'ENTRÉE ───
if __name__ == "__main__":
    run_detection()
