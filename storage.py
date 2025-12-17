# storage.py
import sqlite3
import json
from pathlib import Path

DB_FILE = "soc_demo.db"

def init_db():
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute("""CREATE TABLE IF NOT EXISTS events (
        id TEXT PRIMARY KEY,
        timestamp TEXT,
        source TEXT,
        raw TEXT,
        src_ip TEXT,
        dest_ip TEXT,
        user TEXT,
        method TEXT,
        url TEXT,
        status INTEGER,
        port INTEGER,
        action TEXT,
        extra TEXT
    )""")
    cur.execute("""CREATE TABLE IF NOT EXISTS alerts (
        alert_id TEXT PRIMARY KEY,
        type TEXT,
        severity TEXT,
        priority REAL,
        first_seen TEXT,
        last_seen TEXT,
        ips TEXT,
        users TEXT,
        related_events TEXT,
        notes TEXT
    )""")
    conn.commit()
    conn.close()

def insert_event(ev):
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute("""INSERT OR REPLACE INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (ev.get("id"), ev.get("timestamp"), ev.get("source"), ev.get("raw"),
         ev.get("src_ip"), ev.get("dest_ip"), ev.get("user"),
         ev.get("method"), ev.get("url"), ev.get("status"),
         ev.get("port"), ev.get("action"), json.dumps(ev.get("extra", {})))
    )
    conn.commit()
    conn.close()

def insert_alert(alert):
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute("""INSERT OR REPLACE INTO alerts VALUES (?,?,?,?,?,?,?,?,?,?)""",
        (alert.get("alert_id"), alert.get("type"), alert.get("severity"),
         alert.get("priority_score", 0.0),
         alert.get("first_seen"), alert.get("last_seen"),
         json.dumps(alert.get("ips", [])),
         json.dumps(alert.get("users", [])),
         json.dumps(alert.get("related_events", [])),
         alert.get("notes", "")
        )
    )
    conn.commit()
    conn.close()

def fetch_alerts(limit=500):
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute("SELECT * FROM alerts ORDER BY last_seen DESC LIMIT ?", (limit,))
    rows = cur.fetchall()
    conn.close()
    alerts = []
    for r in rows:
        alerts.append({
            "alert_id": r[0],
            "type": r[1],
            "severity": r[2],
            "priority_score": r[3],
            "first_seen": r[4],
            "last_seen": r[5],
            "ips": json.loads(r[6] or "[]"),
            "users": json.loads(r[7] or "[]"),
            "related_events": json.loads(r[8] or "[]"),
            "notes": r[9],
        })
    return alerts

def fetch_events_for_alert(alert):
    # return event rows by id
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    ids = alert.get("related_events", [])
    if not ids:
        return []
    q = ",".join("?" for _ in ids)
    cur.execute(f"SELECT * FROM events WHERE id IN ({q})", ids)
    rows = cur.fetchall()
    conn.close()
    # map to dicts
    events = []
    for r in rows:
        events.append({
            "id": r[0], "timestamp": r[1], "source": r[2], "raw": r[3],
            "src_ip": r[4], "dest_ip": r[5], "user": r[6],
            "method": r[7], "url": r[8], "status": r[9],
            "port": r[10], "action": r[11], "extra": json.loads(r[12] or "{}")
        })
    return events
