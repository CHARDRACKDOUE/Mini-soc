import os
import json
import threading
import time
from datetime import datetime

from flask import Flask, render_template_string, jsonify

# Import des modules SOC
from detector import run_detection, get_alerts, get_hosts, init_db
from cve_watcher import run_cve_watch, get_cves, init_cve_db
from backup import run_backup, get_backups, init_backup_db

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(__name__)

# ─── INITIALISATION ───
def init_all():
    init_db()
    init_cve_db()
    init_backup_db()


# ─── ROUTES API ───
@app.route("/api/alerts")
def api_alerts():
    return jsonify(get_alerts(20))


@app.route("/api/hosts")
def api_hosts():
    return jsonify(get_hosts())


@app.route("/api/cves")
def api_cves():
    return jsonify(get_cves(10))


@app.route("/api/backups")
def api_backups():
    return jsonify(get_backups(7))


@app.route("/api/scan")
def api_scan():
    """Lance un scan à la demande (pour la démo live)."""
    results = run_detection("192.168.31.0/24")
    return jsonify({"status": "OK", "results": results})


@app.route("/api/backup/now")
def api_backup_now():
    """Lance une sauvegarde à la demande."""
    result = run_backup()
    return jsonify(result)


@app.route("/api/stats")
def api_stats():
    alerts = get_alerts(100)
    hosts  = get_hosts()
    cves   = get_cves(50)
    backups = get_backups(10)
    critiques = len([a for a in alerts if a["level"] == "CRITIQUE"])
    return jsonify({
        "total_alerts":   len(alerts),
        "critiques":      critiques,
        "total_hosts":    len(hosts),
        "suspects":       len([h for h in hosts if h["status"] in ("SUSPECT", "BLOQUÉ")]),
        "total_cves":     len(cves),
        "max_cve_score":  max((c["score"] for c in cves), default=0),
        "total_backups":  len(backups),
        "last_backup":    backups[0]["timestamp"][:16] if backups else "Aucune",
    })


# ─── PAGE PRINCIPALE ───
@app.route("/")
def dashboard():
    with open(os.path.join(BASE_DIR, "templates", "dashboard.html"), "r", encoding="utf-8") as f:
        html = f.read()
    return html


# ─── TÂCHES AUTOMATIQUES ───
def background_tasks():
    """Scan toutes les 5 min + backup toutes les heures."""
    time.sleep(5)  # attente démarrage Flask
    while True:
        print("[AUTO] Cycle de détection automatique...")
        run_detection("192.168.31.0/24")
        run_cve_watch("linux")
        time.sleep(300)  # 5 minutes


def backup_task():
    time.sleep(10)
    while True:
        run_backup()
        time.sleep(3600)  # 1 heure


# ─── LANCEMENT ───
def run_app():
    init_all()

    # Scan initial
    print("[*] Scan initial au démarrage...")
    run_detection("192.168.31.0/24")
    run_cve_watch("linux")
    run_backup()

    # Threads automatiques
    t1 = threading.Thread(target=background_tasks, daemon=True)
    t2 = threading.Thread(target=backup_task, daemon=True)
    t1.start()
    t2.start()

    cert_path = os.path.join(BASE_DIR, "cert", "cert.pem")
    key_path  = os.path.join(BASE_DIR, "cert", "key.pem")
    ssl_ctx   = (cert_path, key_path) if os.path.exists(cert_path) else None

    app.run(host="0.0.0.0", port=5001, ssl_context=ssl_ctx, debug=False)


if __name__ == "__main__":
    run_app()
